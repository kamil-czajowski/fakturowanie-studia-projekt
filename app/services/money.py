"""Exact money arithmetic: ``Decimal`` in memory, integer grosze in the database.

The Phase 1 MVP used binary floats (``REAL``), which silently loses cents. Invoice totals
are legally binding, so integrity of the calculation is part of the security posture.
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

GROSZ = Decimal("0.01")
_NBSP = "\u00a0"


def round_money(value: Decimal) -> Decimal:
    return value.quantize(GROSZ, rounding=ROUND_HALF_UP)


def to_grosze(value: Decimal) -> int:
    return int(round_money(value) * 100)


def from_grosze(grosze: int) -> Decimal:
    return (Decimal(grosze) / 100).quantize(GROSZ)


def format_amount(grosze: int) -> str:
    """Polish notation: ``1234567`` -> ``"12 345,67"`` (non-breaking thousands separator)."""
    sign = "-" if grosze < 0 else ""
    whole, cents = divmod(abs(grosze), 100)
    return f"{sign}{whole:,}".replace(",", _NBSP) + f",{cents:02d}"


def format_quantity(quantity: Decimal) -> str:
    text = format(quantity.normalize(), "f")
    return text.replace(".", ",")
