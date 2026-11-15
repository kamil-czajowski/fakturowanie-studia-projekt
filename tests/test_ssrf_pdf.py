"""SSRF and injection in the PDF generator - the second attack vector of scenario 2."""

from __future__ import annotations

import io
import socket
from datetime import date

import pytest
from fpdf.enums import ResourceAccessPolicy
from pypdf import PdfReader
from pypdf.generic import ArrayObject

from app.services import pdf as pdf_module
from app.services.pdf import DocumentLine, InvoiceDocument, InvoicePdfRenderer, Party
from tests.conftest import World, invoice_payload

SSRF_PAYLOADS = [
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://169.254.170.2/v2/credentials",
    "http://127.0.0.1:22/",
    "file:///etc/passwd",
    "gopher://127.0.0.1:6379/_FLUSHALL",
]


@pytest.fixture
def no_network(monkeypatch):
    """Fail the test if anything tries to open a network connection or resolve a name."""

    def forbidden(*args, **kwargs):
        raise AssertionError(f"unexpected network access: {args!r}")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)


@pytest.mark.parametrize("url", SSRF_PAYLOADS)
def test_logo_url_is_not_accepted_anywhere(world: World, url: str) -> None:
    headers = world.auth("anna")
    as_invoice_field = world.client.post(
        "/api/v1/invoices", json=invoice_payload(world.alfa_id, logo_url=url), headers=headers
    )
    assert as_invoice_field.status_code == 422
    # The Phase 1 "PUT /companies/{id} {logo_url}" endpoint does not exist anymore.
    as_company_update = world.client.put(
        f"/api/v1/companies/{world.alfa_id}", json={"logo_url": url}, headers=headers
    )
    assert as_company_update.status_code == 405
    as_logo_body = world.client.put(
        f"/api/v1/companies/{world.alfa_id}/logo", json={"logo_url": url}, headers=headers
    )
    assert as_logo_body.status_code == 422


def test_pdf_generation_makes_no_network_calls_even_with_injected_markup(world: World, no_network) -> None:
    hostile = '<img src="http://169.254.169.254/latest/meta-data/"><script>alert(1)</script>'
    invoice = world.create_invoice(
        "anna",
        world.alfa_id,
        buyer={"name": hostile[:200], "address": "<iframe src=file:///etc/passwd>"},
        notes='<link rel="stylesheet" href="http://10.0.0.5/admin">\n![x](http://127.0.0.1:8080/x.png)',
    )
    pdf = world.client.get(invoice["pdf_url"], headers=world.auth("anna")).content
    text = "".join("".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages).split())
    # Injected markup is rendered as inert text (whitespace removed because of line wrapping).
    assert '<imgsrc="http://169.254.169.254/latest/meta-data/">' in text
    assert "<iframesrc=file:///etc/passwd>" in text


def test_pdf_contains_no_active_content(world: World) -> None:
    invoice = world.create_invoice("anna", world.alfa_id, notes="javascript:alert(document.domain)")
    pdf = world.client.get(invoice["pdf_url"], headers=world.auth("anna")).content
    reader = PdfReader(io.BytesIO(pdf))
    catalog = reader.trailer["/Root"]
    # fpdf2 sets the initial zoom as an explicit destination array ([page /FitH null]);
    # an action *dictionary* (JavaScript, Launch, URI...) would be a red flag.
    open_action = catalog.get("/OpenAction")
    assert open_action is None or isinstance(open_action.get_object(), ArrayObject)
    for key in ("/AA", "/AcroForm", "/Names", "/JavaScript"):
        assert key not in catalog
    for page in reader.pages:
        assert "/Annots" not in page
        assert "/AA" not in page
    for action in (b"/S /JavaScript", b"/S /Launch", b"/S /URI", b"/S /SubmitForm", b"/EmbeddedFile"):
        assert action not in pdf


def _document(**overrides) -> InvoiceDocument:
    values = {
        "invoice_id": "00000000-0000-4000-8000-000000000000",
        "number": "FV/2026/11/0001",
        "issue_date": date(2026, 11, 14),
        "sale_date": date(2026, 11, 14),
        "due_date": date(2026, 11, 28),
        "payment_method_label": "Przelew",
        "payment_days": 14,
        "seller": Party(name="Alfa", address="ul. A 1", nip="1234563218"),
        "buyer": Party(name="Beta", address="ul. B 2", nip=None),
        "bank_account": None,
        "lines": [DocumentLine(1, "Usługa", __import__("decimal").Decimal("1"), "szt.", 100, "23%", 100)],
        "vat_groups": [],
        "total_net_grosze": 100,
        "total_vat_grosze": 23,
        "total_gross_grosze": 123,
        "currency": "PLN",
        "notes": None,
        "logo_png": None,
    }
    values.update(overrides)
    return InvoiceDocument(**values)


def test_renderer_disables_fpdf_resource_loading(monkeypatch) -> None:
    seen_policies = []
    original_add_page = pdf_module._InvoicePDF.add_page

    def spy(self, *args, **kwargs):
        seen_policies.append(self.resource_access_policy)
        return original_add_page(self, *args, **kwargs)

    monkeypatch.setattr(pdf_module._InvoicePDF, "add_page", spy)
    InvoicePdfRenderer().render(_document())
    assert seen_policies
    assert set(seen_policies) == {ResourceAccessPolicy.NONE}


def test_fpdf_policy_none_really_blocks_urls_and_local_files() -> None:
    from fpdf import FPDF
    from fpdf.errors import FPDFException

    document = FPDF()
    document.resource_access_policy = ResourceAccessPolicy.NONE
    document.add_page()
    for source in ("http://169.254.169.254/latest/meta-data/", "/etc/passwd"):
        with pytest.raises((FPDFException, PermissionError, OSError)):
            document.image(source)


def test_renderer_requires_bundled_fonts(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        InvoicePdfRenderer(fonts_dir=tmp_path)
