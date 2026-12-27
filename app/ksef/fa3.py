"""FA(3) structured invoice: XML generation and offline validation against the official schema.

The XSD files in ``app/assets/ksef`` are unmodified copies from github.com/CIRFMF/ksef-docs
(MIT, Ministerstwo Finansów). Their cross-references are absolute ``http://crd.gov.pl`` URLs;
the resolver below maps them to the local copies and refuses everything else, so validation
never opens a network connection.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from datetime import UTC, datetime
from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from typing import Any

from lxml import etree

from app.schemas import PaymentMethod, VatRate
from app.services.invoices import Totals, stored_totals
from app.services.money import from_grosze

NAMESPACE = "http://crd.gov.pl/wzor/2025/06/25/13775/"
FORM_CODE = {"systemCode": "FA (3)", "schemaVersion": "1-0E", "value": "FA"}

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "assets" / "ksef"
MAIN_SCHEMA = "schemat_FA3_v1-0E.xsd"
_BASE_SCHEMAS = frozenset(
    {"StrukturyDanych_v10-0E.xsd", "ElementarneTypyDanych_v10-0E.xsd", "KodyKrajow_v10-0E.xsd"}
)

# Rate -> (P_12 code, field with the net sum, field with the VAT sum). The service only issues
# domestic invoices, so "0%" is always the domestic rate ("0 KR"), never WDT or export.
_RATES: dict[VatRate, tuple[str, str, str | None]] = {
    VatRate.R23: ("23", "P_13_1", "P_14_1"),
    VatRate.R8: ("8", "P_13_2", "P_14_2"),
    VatRate.R5: ("5", "P_13_3", "P_14_3"),
    VatRate.R0: ("0 KR", "P_13_6_1", None),
    VatRate.ZW: ("zw", "P_13_7", None),
}
_PAYMENT_CODES = {PaymentMethod.CASH: "1", PaymentMethod.CARD: "2", PaymentMethod.TRANSFER: "6"}

_YES, _NO = "1", "2"


class Fa3Error(ValueError):
    """The invoice cannot be expressed as a valid FA(3) document (message is safe to show)."""


class _LocalSchemaResolver(etree.Resolver):  # type: ignore[misc]
    def resolve(self, system_url: str, public_id: str, context: Any) -> Any:
        name = system_url.rsplit("/", 1)[-1]
        if name not in _BASE_SCHEMAS:
            raise ValueError("unexpected schema reference")
        return self.resolve_filename(str(SCHEMA_DIR / name), context)


@lru_cache(maxsize=1)
def _schema() -> etree.XMLSchema:
    parser = etree.XMLParser(no_network=True, resolve_entities=False, load_dtd=False)
    parser.resolvers.add(_LocalSchemaResolver())
    with (SCHEMA_DIR / MAIN_SCHEMA).open("rb") as handle:
        return etree.XMLSchema(etree.parse(handle, parser))


_schema_lock = threading.Lock()  # the error log is stored on the shared schema object


def validate(root: etree._Element) -> None:
    with _schema_lock:
        if _schema().validate(root):
            return
        messages = [str(entry.message) for entry in _schema().error_log]
    # Field names only: the full libxml2 message repeats invoice data.
    fields = sorted({match[1] for text in messages if (match := re.match(r"Element '\{[^}]*\}(\w+)'", text))})
    raise Fa3Error("invoice data is not valid in the FA(3) schema, field(s): " + ", ".join(fields))


def _add(parent: etree._Element, tag: str, text: str | None = None, **attributes: str) -> etree._Element:
    element = etree.SubElement(parent, f"{{{NAMESPACE}}}{tag}", attributes)
    element.text = text
    return element


def _amount(value: Decimal) -> str:
    return format(value, "f")


def _address(parent: etree._Element, address: str) -> None:
    # FA(3) has two free-form address lines, the service stores up to four.
    first, *rest = [line.strip() for line in address.split("\n") if line.strip()]
    element = _add(parent, "Adres")
    _add(element, "KodKraju", "PL")
    _add(element, "AdresL1", first)
    if rest:
        _add(element, "AdresL2", ", ".join(rest))


def _header(root: etree._Element, generated_at: datetime) -> None:
    header = _add(root, "Naglowek")
    _add(header, "KodFormularza", "FA", kodSystemowy="FA (3)", wersjaSchemy="1-0E")
    _add(header, "WariantFormularza", "3")
    _add(header, "DataWytworzeniaFa", generated_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    _add(header, "SystemInfo", "Invoice Service")


def _parties(root: etree._Element, invoice: sqlite3.Row, company: sqlite3.Row) -> None:
    seller = _add(root, "Podmiot1")
    identity = _add(seller, "DaneIdentyfikacyjne")
    _add(identity, "NIP", company["nip"])
    _add(identity, "Nazwa", company["name"])
    _address(seller, company["address"])

    buyer = _add(root, "Podmiot2")
    identity = _add(buyer, "DaneIdentyfikacyjne")
    if invoice["buyer_nip"]:
        _add(identity, "NIP", invoice["buyer_nip"])
    else:
        _add(identity, "BrakID", _YES)  # consumer without a tax number
    _add(identity, "Nazwa", invoice["buyer_name"])
    _address(buyer, invoice["buyer_address"])
    _add(buyer, "JST", _NO)  # not a subordinate unit of a local government
    _add(buyer, "GV", _NO)  # not a member of a VAT group


def _annotations(fa: etree._Element, totals: Totals, exemption_basis: str | None) -> None:
    """Mandatory yes/no declarations. Everything the service does not support is an explicit "no"."""
    notes = _add(fa, "Adnotacje")
    for tag in ("P_16", "P_17", "P_18", "P_18A"):  # cash method, self-billing, reverse charge, split payment
        _add(notes, tag, _NO)
    exemption = _add(notes, "Zwolnienie")
    if any(group.rate == VatRate.ZW for group in totals.groups):
        if not exemption_basis:
            raise Fa3Error("exempt items ('zw') require vat_exemption_basis - KSeF rejects them without it")
        _add(exemption, "P_19", _YES)
        _add(exemption, "P_19A", exemption_basis)
    else:
        _add(exemption, "P_19N", _YES)
    _add(_add(notes, "NoweSrodkiTransportu"), "P_22N", _YES)
    _add(notes, "P_23", _NO)
    _add(_add(notes, "PMarzy"), "P_PMarzyN", _YES)


def _payment(fa: etree._Element, invoice: sqlite3.Row, company: sqlite3.Row) -> None:
    method = PaymentMethod(invoice["payment_method"])
    payment = _add(fa, "Platnosc")
    _add(_add(payment, "TerminPlatnosci"), "Termin", invoice["due_date"])
    _add(payment, "FormaPlatnosci", _PAYMENT_CODES[method])
    if method == PaymentMethod.TRANSFER and company["bank_account"]:
        _add(_add(payment, "RachunekBankowy"), "NrRB", company["bank_account"])


def build_fa3(
    invoice: sqlite3.Row,
    items: list[sqlite3.Row],
    company: sqlite3.Row,
    *,
    generated_at: datetime,
) -> bytes:
    """Return the FA(3) document as UTF-8 XML. Raises ``Fa3Error`` if it would not be valid."""
    totals = stored_totals(items)
    root = etree.Element(f"{{{NAMESPACE}}}Faktura", nsmap={None: NAMESPACE})
    _header(root, generated_at)
    _parties(root, invoice, company)

    fa = _add(root, "Fa")
    _add(fa, "KodWaluty", invoice["currency"])
    _add(fa, "P_1", invoice["issue_date"])
    _add(fa, "P_2", invoice["number"])
    if invoice["sale_date"] != invoice["issue_date"]:
        _add(fa, "P_6", invoice["sale_date"])
    for group in totals.groups:  # VatRate order == schema order
        _, net_field, vat_field = _RATES[group.rate]
        _add(fa, net_field, _amount(group.net))
        if vat_field:
            _add(fa, vat_field, _amount(group.vat))
    _add(fa, "P_15", _amount(from_grosze(invoice["total_gross_grosze"])))
    _annotations(fa, totals, invoice["vat_exemption_basis"])
    _add(fa, "RodzajFaktury", "VAT")
    for line in totals.lines:
        row = _add(fa, "FaWiersz")
        _add(row, "NrWierszaFa", str(line.position))
        _add(row, "P_7", line.item.description)
        _add(row, "P_8A", line.item.unit)
        _add(row, "P_8B", _amount(line.item.quantity))
        _add(row, "P_9A", _amount(line.item.unit_price_net))
        _add(row, "P_11", _amount(line.net))
        _add(row, "P_12", _RATES[line.item.vat_rate][0])
    _payment(fa, invoice, company)

    if invoice["notes"]:
        _add(_add(_add(root, "Stopka"), "Informacje"), "StopkaFaktury", invoice["notes"])

    validate(root)
    document: bytes = etree.tostring(root, xml_declaration=True, encoding="UTF-8")
    return document
