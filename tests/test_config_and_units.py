"""Configuration fail-fast rules and pure functions (money, NIP, IBAN, text, rate limiter)."""

from __future__ import annotations

from decimal import Decimal

import pytest
from pydantic import ValidationError

from app import config
from app.config import Settings
from app.schemas import BuyerIn, InvoiceItemIn, validate_iban_pl, validate_nip
from app.security.rate_limit import SlidingWindowRateLimiter
from app.services.invoices import calculate_totals
from app.services.money import format_amount, format_quantity, round_money, to_grosze
from tests.conftest import make_settings

# ------------------------------------------------------------------------- config ---


@pytest.mark.parametrize(
    "secret",
    ["secret123", "short", "change-me", "a" * 64, "abababababababababababababababab"],
)
def test_weak_jwt_secrets_are_refused(tmp_path, secret: str) -> None:
    with pytest.raises(ValidationError):
        make_settings(tmp_path, jwt_secret=secret)


def test_wildcard_cors_is_refused(tmp_path) -> None:
    with pytest.raises(ValidationError, match="wildcard"):
        make_settings(tmp_path, cors_allowed_origins=["*"])


def test_demo_seeding_is_refused_in_production(tmp_path) -> None:
    with pytest.raises(ValidationError, match="production"):
        make_settings(tmp_path, app_env="production", seed_demo_data=True, demo_password="x" * 20)


def test_demo_seeding_requires_a_strong_password(tmp_path) -> None:
    with pytest.raises(ValidationError, match="DEMO_PASSWORD"):
        make_settings(tmp_path, seed_demo_data=True, demo_password="short")


def test_secure_defaults(monkeypatch) -> None:
    monkeypatch.setenv("INVOICE_JWT_SECRET", "Xq9-very-random-test-value-0123456789abcdef")
    settings = Settings(_secrets_dir=None)
    assert settings.app_env == "production"
    assert settings.docs_enabled is False
    assert settings.hsts_enabled is True
    assert settings.cors_allowed_origins == []
    assert settings.seed_demo_data is False
    assert settings.host == "127.0.0.1"
    assert settings.access_token_ttl_minutes == 15


def test_secret_can_be_mounted_as_a_file(tmp_path, monkeypatch) -> None:
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "invoice_jwt_secret").write_text("file-based-secret-0123456789-abcdefghijkl")
    monkeypatch.delenv("INVOICE_JWT_SECRET", raising=False)
    monkeypatch.setattr(config, "SECRETS_DIR", secrets_dir)
    config.get_settings.cache_clear()
    try:
        settings = config.get_settings()
        assert settings.jwt_secret.get_secret_value() == "file-based-secret-0123456789-abcdefghijkl"
        assert "file-based-secret" not in repr(settings)
    finally:
        config.get_settings.cache_clear()


# -------------------------------------------------------------------------- money ---


def test_money_rounding_is_half_up() -> None:
    assert round_money(Decimal("0.005")) == Decimal("0.01")
    assert round_money(Decimal("2.675")) == Decimal("2.68")
    assert to_grosze(Decimal("1234.565")) == 123457


def test_polish_amount_formatting() -> None:
    assert format_amount(123456789) == "1\u00a0234\u00a0567,89"
    assert format_amount(5) == "0,05"
    assert format_amount(-1500) == "-15,00"
    assert format_quantity(Decimal("1.500")) == "1,5"
    assert format_quantity(Decimal("10")) == "10"


def test_vat_rounding_per_rate_not_per_line() -> None:
    items = [InvoiceItemIn(description="x", quantity=Decimal("1"), unit_price_net=Decimal("0.03"))] * 3
    totals = calculate_totals(items)
    # Per line: 3 x round(0.0069) = 0.03; per rate (correct): round(0.09 * 0.23) = 0.02
    assert totals.vat == Decimal("0.02")
    assert totals.gross == Decimal("0.11")


# ------------------------------------------------------------------ identifiers ---


@pytest.mark.parametrize("nip", ["1234563218", "123-456-32-18", "PL 123 456 32 18", "pl1234563218"])
def test_valid_nip_variants_are_normalised(nip: str) -> None:
    assert validate_nip(nip) == "1234563218"


@pytest.mark.parametrize(
    "nip",
    ["1234563217", "123456321", "12345632189", "abcdefghij", "١٢٣٤٥٦٣٢١٨", "0000000000x"],
)
def test_invalid_nips_are_rejected(nip: str) -> None:
    with pytest.raises(ValueError, match="NIP"):
        validate_nip(nip)


def test_iban_validation() -> None:
    assert validate_iban_pl("PL61 1090 1014 0000 0712 1981 2874") == "PL61109010140000071219812874"
    for bad in ("PL62109010140000071219812874", "DE89370400440532013000", "PL6110901014"):
        with pytest.raises(ValueError, match=r"IBAN|Polish"):
            validate_iban_pl(bad)


# ---------------------------------------------------------------------- text ---


@pytest.mark.parametrize(
    "name",
    [
        "Firma\u202eAZ.O.O Z .PS",  # right-to-left override (visual spoofing)
        "Firma\u200bUkryta",  # zero-width space
        "Firma\x00Null",
        "Firma\nNowa linia",
        "Firma\x1b[31mANSI",
    ],
)
def test_control_and_bidi_characters_are_rejected(name: str) -> None:
    with pytest.raises(ValidationError):
        BuyerIn(name=name, address="ul. X 1")


def test_text_is_normalised_to_nfc() -> None:
    decomposed = "Zaz\u0307o\u0301\u0142c\u0301"  # z/o/c + combining accents (NFD)
    assert BuyerIn(name=decomposed, address="ul. X 1").name == "Zażółć"


def test_address_line_limit() -> None:
    assert BuyerIn(name="A", address="l1\r\nl2\nl3\nl4").address == "l1\nl2\nl3\nl4"
    with pytest.raises(ValidationError):
        BuyerIn(name="A", address="l1\nl2\nl3\nl4\nl5")


# --------------------------------------------------------------- rate limiting ---


def test_sliding_window_rate_limiter() -> None:
    now = [1000.0]
    limiter = SlidingWindowRateLimiter(max_events=2, window_seconds=60, clock=lambda: now[0])
    assert limiter.hit("k") is None
    assert limiter.hit("k") is None
    assert limiter.hit("k") == pytest.approx(60)
    now[0] += 30
    assert limiter.hit("k") == pytest.approx(30)
    now[0] += 31
    assert limiter.hit("k") is None
    assert limiter.hit("other") is None


def test_rate_limiter_memory_is_bounded() -> None:
    limiter = SlidingWindowRateLimiter(max_events=1, window_seconds=60, max_keys=3)
    for key in ("a", "b", "c", "d"):
        limiter.hit(key)
    assert limiter.hit("a") is None  # "a" was evicted, so it starts a fresh window
    assert len(limiter._events) == 3
