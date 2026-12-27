"""Invoice PDF rendering (fpdf2) - SSRF-free by construction.

Fix for SSRF in the PDF generator (Phase 1 fetched ``logo_url`` with ``urllib``):

* the renderer receives only in-memory data - text fields and already-sanitised PNG bytes;
  no code path accepts a URL or a file path coming from a request;
* fpdf2's own resource loader is switched off (``ResourceAccessPolicy.NONE``), so even an
  accidental ``image("http://...")`` or ``image("/etc/passwd")`` call fails closed;
* user data is drawn as plain text (no HTML/Markdown interpretation), so injected markup
  such as ``<img src="http://169.254.169.254/...">`` is printed literally;
* every text is checked against the glyphs of the embedded fonts before drawing - fpdf2
  would silently drop unsupported characters and the PDF would differ from the records;
* the document metadata does not disclose the library name/version.
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.enums import (
    Align,
    MethodReturnValue,
    ResourceAccessPolicy,
    TableBordersLayout,
    TableCellFillMode,
    TextEmphasis,
    XPos,
    YPos,
)
from fpdf.fonts import FontFace

from app.services.fonts import BOLD_FONT, FONTS_DIR, REGULAR_FONT, ensure_printable
from app.services.money import format_amount, format_quantity

FONT_FAMILY = "NotoSans"
DEFAULT_FONTS_DIR = FONTS_DIR

ACCENT = (35, 64, 143)
TEXT = (33, 37, 41)
MUTED = (108, 117, 125)
PANEL = (244, 246, 250)
ZEBRA = (248, 249, 252)
RULE = (222, 226, 230)

PAGE_MARGIN = 16.0
CONTENT_WIDTH = 210.0 - 2 * PAGE_MARGIN


@dataclass(frozen=True)
class Party:
    name: str
    address: str
    nip: str | None


@dataclass(frozen=True)
class DocumentLine:
    position: int
    description: str
    quantity: Decimal
    unit: str
    unit_price_net_grosze: int
    vat_label: str
    net_grosze: int


@dataclass(frozen=True)
class DocumentVatGroup:
    vat_label: str
    net_grosze: int
    vat_grosze: int
    gross_grosze: int


@dataclass(frozen=True)
class InvoiceDocument:
    invoice_id: str
    number: str
    issue_date: date
    sale_date: date
    due_date: date
    payment_method_label: str
    payment_days: int
    seller: Party
    buyer: Party
    bank_account: str | None
    lines: Sequence[DocumentLine]
    vat_groups: Sequence[DocumentVatGroup]
    total_net_grosze: int
    total_vat_grosze: int
    total_gross_grosze: int
    currency: str
    notes: str | None
    logo_png: bytes | None
    vat_exemption_basis: str | None = None


def _fmt_date(value: date) -> str:
    return value.strftime("%d.%m.%Y")


def _fmt_iban(value: str) -> str:
    compact = value.replace(" ", "")
    return " ".join([compact[:4], *[compact[i : i + 4] for i in range(4, len(compact), 4)]])


def _fmt_nip(value: str) -> str:
    return f"{value[:3]}-{value[3:6]}-{value[6:8]}-{value[8:]}" if len(value) == 10 else value


def _reset_fill(pdf: FPDF) -> None:
    # fpdf2 tables inherit the current fill colour as the default cell background;
    # the library default (gray 0) means "no fill", so zebra striping stays as configured.
    pdf.set_fill_color(0)


def _line_count(pdf: FPDF, width: float, line_height: float, text: str) -> int:
    lines = pdf.multi_cell(width, line_height, text, dry_run=True, output=MethodReturnValue.LINES)
    return len(lines) if isinstance(lines, list) else 1


class _InvoicePDF(FPDF):
    footer_text = ""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # fpdf2 replaces its page-count alias ("{nb}" by default) everywhere in the document,
        # user text included: notes "Refund: {nb}000 PLN" would print as "Refund: 1000 PLN"
        # while the database keeps the original. The alias used here consists of random
        # Private Use Area characters, which input validation rejects (category "Co"), so
        # user-supplied text can never contain it. Three characters keep the space fpdf2
        # reserves for the page count the same as for the default alias.
        self.page_count_alias = "".join(chr(0xE000 + secrets.randbelow(0x1900)) for _ in range(3))
        self.alias_nb_pages(self.page_count_alias)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_draw_color(*RULE)
        self.line(PAGE_MARGIN, self.get_y(), 210 - PAGE_MARGIN, self.get_y())
        self.set_y(-12)
        self.set_font(FONT_FAMILY, "", 7)
        self.set_text_color(*MUTED)
        self.cell(CONTENT_WIDTH * 0.8, 5, self.footer_text, align=Align.L)
        self.cell(CONTENT_WIDTH * 0.2, 5, f"Strona {self.page_no()}/{self.page_count_alias}", align=Align.R)


class InvoicePdfRenderer:
    def __init__(self, fonts_dir: Path = DEFAULT_FONTS_DIR) -> None:
        self._fonts_dir = fonts_dir
        self._regular = fonts_dir / REGULAR_FONT
        self._bold = fonts_dir / BOLD_FONT
        for font in (self._regular, self._bold):
            if not font.is_file():
                raise FileNotFoundError(f"missing font file: {font.name}")

    def _ensure_printable(self, doc: InvoiceDocument) -> None:
        """Fail closed instead of producing a document that silently omits characters."""
        texts = [doc.number, doc.seller.name, doc.seller.address, doc.buyer.name, doc.buyer.address]
        texts += [doc.notes or "", doc.bank_account or "", doc.payment_method_label]
        texts.append(doc.vat_exemption_basis or "")
        for line in doc.lines:
            texts += [line.description, line.unit, line.vat_label]
        for text in texts:
            ensure_printable(text, self._fonts_dir)

    def render(self, doc: InvoiceDocument) -> bytes:
        self._ensure_printable(doc)
        pdf = _InvoicePDF(orientation="P", unit="mm", format="A4")
        pdf.resource_access_policy = ResourceAccessPolicy.NONE
        pdf.add_font(FONT_FAMILY, "", str(self._regular))
        pdf.add_font(FONT_FAMILY, "B", str(self._bold))
        pdf.set_margins(PAGE_MARGIN, PAGE_MARGIN, PAGE_MARGIN)
        pdf.set_auto_page_break(auto=True, margin=20)
        pdf.footer_text = f"Dokument wygenerowany elektronicznie przez Invoice Service · ID {doc.invoice_id}"
        pdf.set_title(f"Faktura VAT {doc.number}")
        pdf.set_author(doc.seller.name)
        pdf.set_subject("Faktura VAT")
        pdf.set_creator("Invoice Service")
        pdf.set_producer("Invoice Service")
        pdf.set_lang("pl-PL")
        pdf.set_creation_date(datetime.now(UTC))
        pdf.add_page()

        self._header(pdf, doc)
        self._parties(pdf, doc)
        self._items(pdf, doc)
        self._summary(pdf, doc)
        self._payment(pdf, doc)
        return bytes(pdf.output())

    # ------------------------------------------------------------------- sections ---

    def _header(self, pdf: _InvoicePDF, doc: InvoiceDocument) -> None:
        top = pdf.get_y()
        if doc.logo_png:
            pdf.image(BytesIO(doc.logo_png), x=PAGE_MARGIN, y=top, w=60, h=22, keep_aspect_ratio=True)
        else:
            pdf.set_xy(PAGE_MARGIN, top + 2)
            pdf.set_font(FONT_FAMILY, "B", 15)
            pdf.set_text_color(*ACCENT)
            pdf.multi_cell(90, 7, doc.seller.name, align=Align.L)

        right_x = 210 - PAGE_MARGIN - 80
        pdf.set_xy(right_x, top)
        pdf.set_font(FONT_FAMILY, "B", 20)
        pdf.set_text_color(*ACCENT)
        pdf.cell(80, 9, "FAKTURA VAT", align=Align.R, new_x=XPos.LEFT, new_y=YPos.NEXT)
        pdf.set_x(right_x)
        pdf.set_font(FONT_FAMILY, "B", 11)
        pdf.set_text_color(*TEXT)
        pdf.cell(80, 7, f"nr {doc.number}", align=Align.R, new_x=XPos.LEFT, new_y=YPos.NEXT)
        pdf.ln(1.5)
        for label, value in (
            ("Data wystawienia", _fmt_date(doc.issue_date)),
            ("Data sprzedaży", _fmt_date(doc.sale_date)),
            ("Termin płatności", _fmt_date(doc.due_date)),
        ):
            pdf.set_x(right_x)
            pdf.set_font(FONT_FAMILY, "", 8.5)
            pdf.set_text_color(*MUTED)
            pdf.cell(50, 5, label, align=Align.R)
            pdf.set_font(FONT_FAMILY, "B", 8.5)
            pdf.set_text_color(*TEXT)
            pdf.cell(30, 5, value, align=Align.R, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        rule_y = max(pdf.get_y(), top + 24) + 4
        pdf.set_draw_color(*ACCENT)
        pdf.set_line_width(0.6)
        pdf.line(PAGE_MARGIN, rule_y, 210 - PAGE_MARGIN, rule_y)
        pdf.set_line_width(0.2)
        pdf.set_y(rule_y + 5)

    def _parties(self, pdf: _InvoicePDF, doc: InvoiceDocument) -> None:
        gap = 6.0
        box_w = (CONTENT_WIDTH - gap) / 2
        inner_w = box_w - 8
        blocks = [("SPRZEDAWCA", doc.seller), ("NABYWCA", doc.buyer)]

        def body_height(party: Party) -> float:
            pdf.set_font(FONT_FAMILY, "B", 10)
            name_lines = _line_count(pdf, inner_w, 5.2, party.name)
            pdf.set_font(FONT_FAMILY, "", 9)
            address_lines = _line_count(pdf, inner_w, 4.6, party.address)
            return 5.2 * name_lines + 4.6 * address_lines + (5.6 if party.nip else 0)

        height = max(body_height(party) for _, party in blocks) + 15
        top = pdf.get_y()
        for index, (label, party) in enumerate(blocks):
            x = PAGE_MARGIN + index * (box_w + gap)
            pdf.set_fill_color(*PANEL)
            pdf.rect(x, top, box_w, height, style="F", round_corners=True, corner_radius=2.5)
            pdf.set_fill_color(*ACCENT)
            pdf.rect(x, top, 1.4, height, style="F")
            pdf.set_xy(x + 5, top + 4)
            pdf.set_font(FONT_FAMILY, "B", 7.5)
            pdf.set_text_color(*MUTED)
            pdf.cell(inner_w, 4.5, label, new_x=XPos.LEFT, new_y=YPos.NEXT)
            pdf.ln(1)
            pdf.set_x(x + 5)
            pdf.set_font(FONT_FAMILY, "B", 10)
            pdf.set_text_color(*TEXT)
            pdf.multi_cell(inner_w, 5.2, party.name, new_x=XPos.LEFT, new_y=YPos.NEXT)
            pdf.set_x(x + 5)
            pdf.set_font(FONT_FAMILY, "", 9)
            pdf.multi_cell(inner_w, 4.6, party.address, new_x=XPos.LEFT, new_y=YPos.NEXT)
            if party.nip:
                pdf.set_x(x + 5)
                pdf.ln(1)
                pdf.set_x(x + 5)
                pdf.set_font(FONT_FAMILY, "B", 9)
                pdf.cell(inner_w, 4.6, f"NIP: {_fmt_nip(party.nip)}")
        pdf.set_y(top + height + 8)

    def _items(self, pdf: _InvoicePDF, doc: InvoiceDocument) -> None:
        pdf.set_font(FONT_FAMILY, "", 8.5)
        pdf.set_text_color(*TEXT)
        pdf.set_draw_color(*RULE)
        _reset_fill(pdf)
        headings = ("Lp.", "Nazwa towaru / usługi", "Ilość", "J.m.", "Cena netto", "VAT", "Wartość netto")
        with pdf.table(
            width=CONTENT_WIDTH,
            col_widths=(8, 68, 15, 11, 22, 11, 25),
            text_align=("CENTER", "LEFT", "RIGHT", "CENTER", "RIGHT", "CENTER", "RIGHT"),
            headings_style=FontFace(emphasis=TextEmphasis.B, color=(255, 255, 255), fill_color=ACCENT),
            cell_fill_color=ZEBRA,
            cell_fill_mode=TableCellFillMode.ROWS,
            borders_layout=TableBordersLayout.HORIZONTAL_LINES,
            line_height=5.2,
            padding=(1.8, 1.6),
            repeat_headings=1,
        ) as table:
            header = table.row()
            for heading in headings:
                header.cell(heading)
            for line in doc.lines:
                row = table.row()
                row.cell(str(line.position))
                row.cell(line.description)
                row.cell(format_quantity(line.quantity))
                row.cell(line.unit)
                row.cell(format_amount(line.unit_price_net_grosze))
                row.cell(line.vat_label)
                row.cell(format_amount(line.net_grosze))
        pdf.ln(6)

    def _summary(self, pdf: _InvoicePDF, doc: InvoiceDocument) -> None:
        needed = 14 + 7 * (len(doc.vat_groups) + 2) + 20
        if pdf.will_page_break(needed):
            pdf.add_page()
        pdf.set_font(FONT_FAMILY, "", 8.5)
        pdf.set_text_color(*TEXT)
        pdf.set_draw_color(*RULE)
        _reset_fill(pdf)
        bold = FontFace(emphasis=TextEmphasis.B)
        with pdf.table(
            width=106,
            align=Align.R,
            col_widths=(22, 28, 28, 28),
            text_align=("CENTER", "RIGHT", "RIGHT", "RIGHT"),
            headings_style=FontFace(emphasis=TextEmphasis.B, color=ACCENT, fill_color=PANEL),
            borders_layout=TableBordersLayout.HORIZONTAL_LINES,
            line_height=5.2,
            padding=(1.6, 1.6),
        ) as table:
            header = table.row()
            for heading in ("Stawka VAT", "Wartość netto", "Kwota VAT", "Wartość brutto"):
                header.cell(heading)
            for group in doc.vat_groups:
                row = table.row()
                row.cell(group.vat_label)
                row.cell(format_amount(group.net_grosze))
                row.cell(format_amount(group.vat_grosze))
                row.cell(format_amount(group.gross_grosze))
            total = table.row()
            total.cell("Razem", style=bold)
            total.cell(format_amount(doc.total_net_grosze), style=bold)
            total.cell(format_amount(doc.total_vat_grosze), style=bold)
            total.cell(format_amount(doc.total_gross_grosze), style=bold)

        pdf.ln(5)
        box_y = pdf.get_y()
        box_w = 106.0
        box_x = 210 - PAGE_MARGIN - box_w
        pdf.set_fill_color(*ACCENT)
        pdf.rect(box_x, box_y, box_w, 14, style="F", round_corners=True, corner_radius=2.5)
        pdf.set_text_color(255, 255, 255)
        pdf.set_xy(box_x + 5, box_y + 2)
        pdf.set_font(FONT_FAMILY, "B", 9)
        pdf.cell(40, 10, "DO ZAPŁATY")
        pdf.set_font(FONT_FAMILY, "B", 15)
        pdf.set_xy(box_x + 40, box_y + 2)
        pdf.cell(box_w - 45, 10, f"{format_amount(doc.total_gross_grosze)} {doc.currency}", align=Align.R)
        pdf.set_text_color(*TEXT)
        pdf.set_y(box_y + 22)

    def _payment(self, pdf: _InvoicePDF, doc: InvoiceDocument) -> None:
        rows = [
            ("Forma płatności", doc.payment_method_label),
            ("Termin płatności", f"{_fmt_date(doc.due_date)} ({doc.payment_days} dni)"),
        ]
        if doc.bank_account:
            rows.append(("Numer rachunku", _fmt_iban(doc.bank_account)))
        if pdf.will_page_break(8 + 6 * len(rows)):
            pdf.add_page()
        pdf.set_font(FONT_FAMILY, "B", 8)
        pdf.set_text_color(*MUTED)
        pdf.cell(0, 6, "PŁATNOŚĆ", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        for label, value in rows:
            pdf.set_font(FONT_FAMILY, "", 9)
            pdf.set_text_color(*MUTED)
            pdf.cell(36, 5.5, label)
            pdf.set_font(FONT_FAMILY, "B", 9)
            pdf.set_text_color(*TEXT)
            pdf.cell(0, 5.5, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        for heading, text in (
            ("PODSTAWA ZWOLNIENIA Z VAT", doc.vat_exemption_basis),
            ("UWAGI", doc.notes),
        ):
            if not text:
                continue
            pdf.ln(4)
            pdf.set_font(FONT_FAMILY, "B", 8)
            pdf.set_text_color(*MUTED)
            pdf.cell(0, 6, heading, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font(FONT_FAMILY, "", 9)
            pdf.set_text_color(*TEXT)
            pdf.multi_cell(0, 4.8, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
