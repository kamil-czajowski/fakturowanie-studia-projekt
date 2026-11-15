"""Business logic: issuing invoices, VAT maths, numbering, listing and PDF download."""

from __future__ import annotations

import io
from datetime import date, timedelta

import pytest
from pypdf import PdfReader

from tests.conftest import World, invoice_payload


def _items(*rows: tuple[str, str, str, str]) -> list[dict]:
    return [
        {"description": desc, "quantity": qty, "unit_price_net": price, "vat_rate": rate}
        for desc, qty, price, rate in rows
    ]


def test_vat_is_computed_per_rate_with_exact_decimals(world: World) -> None:
    invoice = world.create_invoice(
        "anna",
        world.alfa_id,
        items=_items(
            ("Transport", "2", "1800.00", "23"),
            ("Ubezpieczenie", "1", "150.00", "zw"),
            ("Paleta", "12", "45.00", "8"),
            ("Drobne", "3", "0.33", "23"),
        ),
    )
    assert invoice["totals"] == {"net": "4290.99", "vat": "871.43", "gross": "5162.42", "currency": "PLN"}
    assert invoice["vat_summary"] == [
        {"vat_rate": "23%", "net": "3600.99", "vat": "828.23", "gross": "4429.22"},
        {"vat_rate": "8%", "net": "540.00", "vat": "43.20", "gross": "583.20"},
        {"vat_rate": "zw", "net": "150.00", "vat": "0.00", "gross": "150.00"},
    ]
    assert [item["net_value"] for item in invoice["items"]] == ["3600.00", "150.00", "540.00", "0.99"]


def test_json_float_amounts_do_not_lose_cents(world: World) -> None:
    invoice = world.create_invoice(
        "anna", world.alfa_id, items=[{"description": "Usługa", "quantity": 3, "unit_price_net": 0.1}]
    )
    assert invoice["totals"]["net"] == "0.30"


def test_invoice_numbers_are_sequential_per_company_and_month(world: World) -> None:
    first = world.create_invoice("celina", world.alfa_id)
    second = world.create_invoice("celina", world.alfa_id)
    other_company = world.create_invoice("celina", world.beta_id)
    prefix = f"FV/{date.today():%Y}/{date.today():%m}/"
    assert first["number"] == prefix + "0001"
    assert second["number"] == prefix + "0002"
    assert other_company["number"] == prefix + "0001"


def test_dates_and_payment_terms(world: World) -> None:
    issue = date.today() - timedelta(days=5)
    invoice = world.create_invoice(
        "anna", world.alfa_id, issue_date=issue.isoformat(), payment_days=30, payment_method="cash"
    )
    assert invoice["issue_date"] == issue.isoformat()
    assert invoice["sale_date"] == issue.isoformat()
    assert invoice["due_date"] == (issue + timedelta(days=30)).isoformat()
    assert invoice["payment_method"] == "cash"


def test_create_returns_location_header(world: World) -> None:
    response = world.client.post(
        "/api/v1/invoices", json=invoice_payload(world.alfa_id), headers=world.auth("anna")
    )
    assert response.status_code == 201
    assert response.headers["Location"] == f"/api/v1/invoices/{response.json()['id']}"


def test_list_search_and_pagination(world: World) -> None:
    for name in ("Kowalski Jan", "Nowak Sp. z o.o.", "Kowalska Maria"):
        payload_buyer = {"name": name, "address": "ul. Prosta 1\n00-001 Warszawa"}
        world.create_invoice("anna", world.alfa_id, buyer=payload_buyer)

    headers = world.auth("anna")
    everything = world.client.get("/api/v1/invoices", headers=headers).json()
    assert everything["total"] == 3

    found = world.client.get("/api/v1/invoices", params={"q": "Kowal"}, headers=headers).json()
    assert sorted(item["buyer_name"] for item in found["items"]) == ["Kowalska Maria", "Kowalski Jan"]

    page = world.client.get("/api/v1/invoices", params={"limit": 2, "offset": 2}, headers=headers).json()
    assert page["total"] == 3
    assert len(page["items"]) == 1
    assert page["items"][0]["pdf_url"].endswith("/pdf")


def test_get_invoice_detail(world: World) -> None:
    created = world.create_invoice("anna", world.alfa_id, notes="Płatne w terminie.")
    fetched = world.client.get(f"/api/v1/invoices/{created['id']}", headers=world.auth("anna")).json()
    assert fetched == created
    assert fetched["company"] == {"id": world.alfa_id, "name": "Alfa Consulting Sp. z o.o."}
    assert fetched["buyer"]["nip"] == "1112223332"


def test_pdf_download_is_a_valid_polish_invoice(world: World) -> None:
    invoice = world.create_invoice("anna", world.alfa_id)
    response = world.client.get(invoice["pdf_url"], headers=world.auth("anna"))
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    expected_name = "Faktura_" + invoice["number"].replace("/", "_") + ".pdf"
    assert response.headers["content-disposition"] == f'attachment; filename="{expected_name}"'
    assert response.content.startswith(b"%PDF-")

    reader = PdfReader(io.BytesIO(response.content))
    text = " ".join(page.extract_text() for page in reader.pages)
    assert "FAKTURA VAT" in text
    assert invoice["number"] in text
    assert "Zażółć Gęślą Jaźń" in text
    assert "DO ZAPŁATY" in text
    assert reader.metadata.title == f"Faktura VAT {invoice['number']}"
    assert "fpdf" not in (reader.metadata.producer or "").lower()


def test_long_invoice_spans_pages(world: World) -> None:
    items = _items(*[(f"Pozycja nr {i} " + "opis " * 12, "1", "10.00", "23") for i in range(50)])
    invoice = world.create_invoice("anna", world.alfa_id, items=items)
    response = world.client.get(invoice["pdf_url"], headers=world.auth("anna"))
    assert len(PdfReader(io.BytesIO(response.content)).pages) >= 2


@pytest.mark.parametrize(
    "overrides",
    [
        {"buyer": {"name": "X", "nip": "1234567890", "address": "a"}},  # bad NIP checksum
        {"items": _items(("A", "1", "10.00", "7"))},  # unknown VAT rate
        {"items": _items(("A", "0", "10.00", "23"))},  # zero quantity
        {"items": _items(("A", "1", "10.001", "23"))},  # sub-grosz price
        {"items": _items(("A", "1", "-5.00", "23"))},  # negative price
        {"items": _items(("A", "1", "99999999.00", "23"))},  # above the limit
        {"items": []},  # no items
        {"items": _items(*[("A", "1", "1.00", "23")] * 51)},  # too many items
        {"issue_date": "2000-01-01"},  # far in the past
        {"issue_date": (date.today() + timedelta(days=90)).isoformat()},  # far in the future
        {"payment_days": 365},
        {"payment_method": "bitcoin"},
        {"buyer": {"name": "", "address": "a"}},
        {"buyer": {"name": "A" * 201, "address": "a"}},
    ],
)
def test_invalid_payloads_are_rejected(world: World, overrides: dict) -> None:
    response = world.client.post(
        "/api/v1/invoices", json=invoice_payload(world.alfa_id, **overrides), headers=world.auth("anna")
    )
    assert response.status_code == 422, response.text


def test_invoice_creation_is_rate_limited_per_user(make_world) -> None:
    world = make_world(write_max_per_minute=2)
    world.create_invoice("anna", world.alfa_id)
    world.create_invoice("anna", world.alfa_id)
    response = world.client.post(
        "/api/v1/invoices", json=invoice_payload(world.alfa_id), headers=world.auth("anna")
    )
    assert response.status_code == 429
