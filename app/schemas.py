"""API contracts (Pydantic) - strict input validation and output allow-lists.

* ``extra="forbid"`` on every input model: unknown fields such as ``company_id`` in the wrong
  place, ``number``, ``total_gross``, ``created_by`` or ``logo_url`` are rejected with 422
  (fix for Mass Assignment - the client cannot set server-controlled attributes);
* text is normalised to NFC and may not contain control, bidirectional-override or line/
  paragraph-separator characters, nor stacks of combining marks (log/PDF injection and
  "Trojan Source"-style visual spoofing of invoice data); length limits are re-checked
  *after* normalisation (NFC can expand a single character into three);
* only characters the invoice fonts can print are accepted - fpdf2 silently skips missing
  glyphs, so the PDF would otherwise differ from the stored data;
* NIP numbers are verified with the official checksum, money is ``Decimal`` with fixed
  precision, every list and string has an upper bound (resource exhaustion);
* response models are explicit allow-lists - internal fields (password hashes, file
  names, storage paths, checksums) can never leak into API responses.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import date, datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    model_validator,
)

from app.services.fonts import ensure_printable

# ------------------------------------------------------------------- text hygiene ---

_BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# Zl/Zp: U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR act as line breaks in many
# viewers and log readers - a "single-line" field must not contain them.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# After NFC, Polish (and other European) text needs at most one or two combining marks per
# letter; long stacks ("Zalgo" text) are drawn over neighbouring lines of the PDF.
MAX_COMBINING_MARKS = 2

SINGLE_LINE_MAX = 200
ADDRESS_MAX = 300
NOTES_MAX = 1000


def _check_text(value: str, *, allow_newlines: bool, max_length: int, max_lines: int = 1) -> str:
    value = unicodedata.normalize("NFC", value.replace("\r\n", "\n")).strip()
    combining_run = 0
    for char in value:
        if char == "\n" and allow_newlines:
            combining_run = 0
            continue
        category = unicodedata.category(char)
        if char in _BIDI_CONTROLS or category in _FORBIDDEN_CATEGORIES:
            raise ValueError("text contains forbidden control or formatting characters")
        combining_run = combining_run + 1 if category.startswith("M") else 0
        if combining_run > MAX_COMBINING_MARKS:
            raise ValueError("text contains too many combining marks")
    # Normalisation may lengthen the text: the limit applies to what is stored and printed
    # (a longer value would be persisted and then fail every read of the invoice).
    if len(value) > max_length:
        raise ValueError(f"text longer than {max_length} characters after normalisation")
    if value.count("\n") >= max_lines:
        raise ValueError(f"text may span at most {max_lines} line(s)")
    if not value:
        raise ValueError("text must not be empty")
    return ensure_printable(value)


def _single_line(value: str) -> str:
    return _check_text(value, allow_newlines=False, max_length=SINGLE_LINE_MAX)


def _address(value: str) -> str:
    return _check_text(value, allow_newlines=True, max_length=ADDRESS_MAX, max_lines=4)


def _notes(value: str) -> str:
    return _check_text(value, allow_newlines=True, max_length=NOTES_MAX, max_lines=10)


SingleLineText = Annotated[
    str, StringConstraints(min_length=1, max_length=SINGLE_LINE_MAX), AfterValidator(_single_line)
]
AddressText = Annotated[
    str, StringConstraints(min_length=1, max_length=ADDRESS_MAX), AfterValidator(_address)
]
NotesText = Annotated[str, StringConstraints(min_length=1, max_length=NOTES_MAX), AfterValidator(_notes)]


# Plain-function variants of the same rules, for input that does not arrive through the API
# (management CLI) but still ends up on invoices.
def validate_single_line(value: str, *, max_length: int = SINGLE_LINE_MAX) -> str:
    return _check_text(value, allow_newlines=False, max_length=max_length)


def validate_address(value: str) -> str:
    return _address(value)


_USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}")


def validate_username(value: str) -> str:
    username = value.strip().lower()
    if not _USERNAME_RE.fullmatch(username):
        raise ValueError("username must be 3-64 characters: a-z, 0-9, '.', '_' or '-'")
    return username


# ------------------------------------------------------------------ domain values ---

_NIP_WEIGHTS = (6, 5, 7, 2, 3, 4, 5, 6, 7)
_NIP_RE = re.compile(r"[0-9]{10}")  # ASCII digits only - \d would also accept e.g. Arabic digits


def validate_nip(value: str) -> str:
    digits = re.sub(r"[\s-]", "", value)
    if digits[:2].upper() == "PL":
        digits = digits[2:]
    if not _NIP_RE.fullmatch(digits):
        raise ValueError("NIP must consist of 10 digits")
    checksum = sum(weight * int(digit) for weight, digit in zip(_NIP_WEIGHTS, digits, strict=False)) % 11
    if checksum == 10 or checksum != int(digits[9]):
        raise ValueError("invalid NIP checksum")
    return digits


_IBAN_RE = re.compile(r"PL[0-9]{26}")


def validate_iban_pl(value: str) -> str:
    compact = re.sub(r"\s", "", value).upper()
    if not _IBAN_RE.fullmatch(compact):
        raise ValueError("bank account must be a Polish IBAN (PL + 26 digits)")
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(char, 36)) for char in rearranged)
    if int(numeric) % 97 != 1:
        raise ValueError("invalid IBAN checksum")
    return compact


Nip = Annotated[str, StringConstraints(max_length=20), AfterValidator(validate_nip)]


class VatRate(StrEnum):
    R23 = "23"
    R8 = "8"
    R5 = "5"
    R0 = "0"
    ZW = "zw"

    @property
    def multiplier(self) -> Decimal:
        return Decimal(self.value) / 100 if self.value.isdigit() else Decimal(0)

    @property
    def label(self) -> str:
        return f"{self.value}%" if self.value.isdigit() else self.value


class PaymentMethod(StrEnum):
    TRANSFER = "transfer"
    CASH = "cash"
    CARD = "card"

    @property
    def label(self) -> str:
        return {"transfer": "Przelew", "cash": "Gotówka", "card": "Karta płatnicza"}[self.value]


def _float_to_decimal(value: object) -> object:
    # JSON numbers arrive as binary floats. Convert them through their shortest repr, so 0.1
    # becomes Decimal("0.1"); values like 0.30000000000000004 then fail the precision check
    # instead of being silently rounded. Strings ("12.30") are the preferred wire format.
    if isinstance(value, float):
        return Decimal(repr(value))
    return value


Money = Annotated[
    Decimal,
    BeforeValidator(_float_to_decimal),
    Field(ge=0, le=Decimal("10000000"), max_digits=10, decimal_places=2),
]
Quantity = Annotated[
    Decimal,
    BeforeValidator(_float_to_decimal),
    Field(gt=0, le=Decimal("1000000"), max_digits=10, decimal_places=3),
]
Unit = Annotated[
    str,
    StringConstraints(min_length=1, max_length=10, pattern=r"^[\w.\-/ ²³]+$"),
    AfterValidator(_single_line),
]

# ---------------------------------------------------------------------- base model ---


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------------------- auth ---


class LoginIn(StrictModel):
    username: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    password: Annotated[SecretStr, Field(min_length=1, max_length=128)]


class TokenOut(BaseModel):
    access_token: str
    token_type: str = Field(default="bearer")
    expires_in: int


class CompanyRef(BaseModel):
    id: UUID
    name: str


class UserOut(BaseModel):
    id: UUID
    username: str
    full_name: str
    companies: list[CompanyRef]


# ----------------------------------------------------------------------- companies ---


class CompanyOut(BaseModel):
    id: UUID
    name: str
    nip: str
    address: str
    bank_account: str | None
    has_logo: bool


# ------------------------------------------------------------------------ invoices ---


class InvoiceItemIn(StrictModel):
    description: SingleLineText
    quantity: Quantity
    unit: Unit = "szt."
    unit_price_net: Money
    vat_rate: VatRate = VatRate.R23


class BuyerIn(StrictModel):
    name: SingleLineText
    nip: Nip | None = None
    address: AddressText


MAX_BACKDATE = timedelta(days=365)
# An invoice is issued "today"; one day of tolerance covers clients in a time zone ahead of
# the server (Poland vs. UTC around midnight). Post-dating further is not allowed.
MAX_FORWARD_DATE = timedelta(days=1)
MAX_SALE_DATE_OFFSET = timedelta(days=60)


class InvoiceCreate(StrictModel):
    company_id: UUID
    buyer: BuyerIn
    issue_date: date | None = None
    sale_date: date | None = None
    payment_days: int = Field(default=14, ge=0, le=120)
    payment_method: PaymentMethod = PaymentMethod.TRANSFER
    notes: NotesText | None = None
    # Legal basis of the exemption, required on invoices with "zw" items (art. 106e ust. 1 pkt 19).
    vat_exemption_basis: SingleLineText | None = None
    items: list[InvoiceItemIn] = Field(min_length=1, max_length=50)

    @property
    def has_exempt_items(self) -> bool:
        return any(item.vat_rate == VatRate.ZW for item in self.items)

    @model_validator(mode="after")
    def _check_exemption_basis(self) -> InvoiceCreate:
        if self.vat_exemption_basis is not None and not self.has_exempt_items:
            raise ValueError("vat_exemption_basis applies only to invoices with 'zw' items")
        return self

    @model_validator(mode="after")
    def _check_dates(self) -> InvoiceCreate:
        today = date.today()
        issue = self.issue_date or today
        if not today - MAX_BACKDATE <= issue <= today + MAX_FORWARD_DATE:
            raise ValueError("issue_date must be within the last 365 days and not in the future")
        if self.sale_date is not None and not (
            issue - MAX_BACKDATE <= self.sale_date <= issue + MAX_SALE_DATE_OFFSET
        ):
            raise ValueError("sale_date is too far from issue_date")
        return self


class BuyerOut(BaseModel):
    name: str
    nip: str | None
    address: str


class InvoiceItemOut(BaseModel):
    position: int
    description: str
    quantity: str
    unit: str
    unit_price_net: str
    vat_rate: str
    net_value: str


class VatSummaryOut(BaseModel):
    vat_rate: str
    net: str
    vat: str
    gross: str


class TotalsOut(BaseModel):
    net: str
    vat: str
    gross: str
    currency: str


class InvoiceSummaryOut(BaseModel):
    id: UUID
    number: str
    company: CompanyRef
    buyer_name: str
    issue_date: date
    due_date: date
    total_gross: str
    currency: str
    pdf_url: str


class InvoiceOut(BaseModel):
    id: UUID
    number: str
    company: CompanyRef
    buyer: BuyerOut
    issue_date: date
    sale_date: date
    due_date: date
    payment_method: PaymentMethod
    notes: str | None
    vat_exemption_basis: str | None
    items: list[InvoiceItemOut]
    vat_summary: list[VatSummaryOut]
    totals: TotalsOut
    pdf_url: str
    created_at: datetime


class KsefSubmissionOut(BaseModel):
    status: Literal["pending", "sent", "accepted", "rejected"]
    environment: str
    ksef_number: str | None
    verification_url: str | None
    upo_url: str | None
    error: str | None
    updated_at: datetime


class InvoicePage(BaseModel):
    items: list[InvoiceSummaryOut]
    total: int
    limit: int
    offset: int
