"""Second independent review (December 2026): the issued document must match the records.

* characters without a glyph in the embedded fonts were silently dropped from the PDF
  (notes "1中000 PLN" stored, "1000 PLN" printed);
* NFC normalisation could lengthen text past the field limit - the invoice was stored, but
  every later read failed with HTTP 500;
* U+2028/U+2029 and stacks of combining marks passed "single-line" validation;
* an issue date before the company's latest invoice produced a number in an earlier,
  possibly settled VAT period (antedating), and post-dating by up to 30 days was accepted.
"""

from __future__ import annotations

import io
import unicodedata
from datetime import date, timedelta

import pytest
from pypdf import PdfReader

from app.services.fonts import UnprintableTextError, unprintable_characters
from app.services.pdf import InvoicePdfRenderer, Party
from tests.conftest import World
from tests.test_ssrf_pdf import _document


def _invoice_count(world: World) -> int:
    with world.db() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM invoices").fetchone()[0])


def _post(world: World, **overrides):
    from tests.conftest import invoice_payload

    return world.client.post(
        "/api/v1/invoices", json=invoice_payload(world.alfa_id, **overrides), headers=world.auth("anna")
    )


# ------------------------------------------------------------- unprintable glyphs ---


@pytest.mark.parametrize(
    "overrides",
    [
        {"notes": "Rabat: 1中000 PLN"},  # CJK digit-like spoofing of an amount
        {"buyer": {"name": "Kontrahent 🙂 Sp. z o.o.", "address": "ul. A 1"}},
        {"buyer": {"name": "Kontrahent", "address": "ul. A 1\n東京"}},
        {"items": [{"description": "Usługa 漢字", "quantity": "1", "unit_price_net": "1.00"}]},
        {"items": [{"description": "Usługa", "unit": "個", "quantity": "1", "unit_price_net": "1.00"}]},
    ],
)
def test_text_that_cannot_be_printed_is_rejected(world: World, overrides: dict) -> None:
    response = _post(world, **overrides)
    assert response.status_code == 422
    assert "cannot be printed" in response.text
    assert _invoice_count(world) == 0


def test_polish_and_common_typographic_characters_are_printable(world: World) -> None:
    text = "ąćęłńóśźż ĄĆĘŁŃÓŚŹŻ € § ² ³ – — „cytat” «x» №"
    assert unprintable_characters(text) == []
    response = _post(world, notes=text)
    assert response.status_code == 201, response.text
    pdf = world.client.get(f"/api/v1/invoices/{response.json()['id']}/pdf", headers=world.auth("anna"))
    extracted = "".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.content)).pages)
    assert "ąćęłńóśźż" in extracted


def test_renderer_fails_closed_on_unprintable_text() -> None:
    # Defence in depth for callers that bypass the API validation (CLI, future importers).
    with pytest.raises(UnprintableTextError):
        InvoicePdfRenderer().render(_document(buyer=Party(name="Firma 中", address="ul. B 2", nip=None)))


# --------------------------------------------------------- separators / combining ---


@pytest.mark.parametrize("separator", [chr(0x2028), chr(0x2029)])  # LINE / PARAGRAPH SEPARATOR
def test_line_and_paragraph_separators_are_rejected(world: World, separator: str) -> None:
    response = _post(world, buyer={"name": f"Firma A{separator}Firma B", "address": "ul. A 1"})
    assert response.status_code == 422


def test_stacked_combining_marks_are_rejected(world: World) -> None:
    zalgo = "Kwota" + "́̂̃̄̅" * 3
    response = _post(world, notes=zalgo)
    assert response.status_code == 422


def test_decomposed_polish_text_is_normalised_and_accepted(world: World) -> None:
    decomposed = unicodedata.normalize("NFD", "Zażółć Gęślą Jaźń")
    response = _post(world, buyer={"name": decomposed, "address": "ul. A 1"})
    assert response.status_code == 201, response.text
    assert response.json()["buyer"]["name"] == "Zażółć Gęślą Jaźń"


# ------------------------------------------------------ length after normalisation ---


def test_length_limit_applies_after_normalisation(world: World) -> None:
    # U+FB2C is excluded from composition: NFC turns it into three code points.
    response = _post(world, items=[{"description": "שּׁ" * 200, "quantity": "1", "unit_price_net": "1.00"}])
    assert response.status_code == 422
    assert "after normalisation" in response.text
    assert _invoice_count(world) == 0


def test_stored_invoice_stays_readable_if_input_rules_tighten(world: World) -> None:
    invoice = world.create_invoice("anna", world.alfa_id)
    with world.db() as conn:
        conn.execute(
            "UPDATE invoice_items SET description = ? WHERE invoice_id = ?", ("x" * 600, invoice["id"])
        )
    response = world.client.get(f"/api/v1/invoices/{invoice['id']}", headers=world.auth("anna"))
    assert response.status_code == 200
    assert response.json()["items"][0]["description"] == "x" * 600


# --------------------------------------------------------- chronological numbering ---


def test_backdating_before_the_latest_invoice_is_rejected(world: World) -> None:
    today = date.today()
    world.create_invoice("anna", world.alfa_id)
    response = _post(world, issue_date=(today - timedelta(days=40)).isoformat())
    assert response.status_code == 409
    assert _invoice_count(world) == 1
    # Same day is fine, and the rule is per company.
    assert _post(world, issue_date=today.isoformat()).status_code == 201
    other = world.create_invoice("bartek", world.beta_id, issue_date=(today - timedelta(days=40)).isoformat())
    assert other["number"].startswith(f"FV/{today - timedelta(days=40):%Y/%m}/")


def test_backdated_first_invoice_then_chronological_sequence(world: World) -> None:
    start = date.today() - timedelta(days=10)
    first = world.create_invoice("anna", world.alfa_id, issue_date=start.isoformat())
    second = world.create_invoice("anna", world.alfa_id, issue_date=(start + timedelta(days=2)).isoformat())
    assert first["issue_date"] < second["issue_date"]


@pytest.mark.parametrize("days_ahead", [2, 30])
def test_post_dating_is_rejected(world: World, days_ahead: int) -> None:
    response = _post(world, issue_date=(date.today() + timedelta(days=days_ahead)).isoformat())
    assert response.status_code == 422
    assert _invoice_count(world) == 0


def test_one_day_ahead_is_tolerated_for_time_zones(world: World) -> None:
    response = _post(world, issue_date=(date.today() + timedelta(days=1)).isoformat())
    assert response.status_code == 201, response.text
