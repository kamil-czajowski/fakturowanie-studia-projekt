"""Regression tests for the independent security review: resource exhaustion (DoS) and
integrity issues that pattern-based scanners do not report."""

from __future__ import annotations

import io
import json
import logging
import threading
import time

import pytest
from PIL import Image
from pypdf import PdfReader

from app.logging_config import JsonFormatter
from app.routers import auth as auth_router
from app.security import passwords
from app.security.passwords import MAX_PARALLEL_HASHES, PasswordHasherBusyError
from app.security.tokens import LEEWAY_SECONDS, revocation_purge_cutoff
from app.services.images import JPEG_MAGIC, InvalidImageError, sanitize_logo
from tests.conftest import PASSWORD, World, invoice_payload

# ----------------------------------------------------------- request size / validation ---


def test_json_endpoints_have_a_small_body_limit(world: World) -> None:
    body = json.dumps({"username": "anna", "password": "x" * (70 * 1024)}).encode()
    response = world.client.post(
        "/api/v1/auth/login", content=body, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413


def test_validation_error_response_is_bounded(world: World) -> None:
    # ~4 000 unexpected keys fit under the body limit and each produces an error.
    payload = {"username": "anna", "password": "x", **{f"k{i}": 0 for i in range(4000)}}
    response = world.client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == 422
    body = response.json()
    assert len(body["detail"]) == 20
    assert body["error_count"] >= 4000
    assert len(response.content) < 4096


def test_malformed_login_requests_count_towards_the_ip_limit(make_world) -> None:
    world = make_world(login_max_attempts_per_ip=3)
    statuses = [world.client.post("/api/v1/auth/login", json={"junk": i}).status_code for i in range(4)]
    assert statuses == [422, 422, 422, 429]


def test_logo_upload_route_has_its_own_larger_limit(world: World) -> None:
    noise = Image.frombytes("RGB", (200, 150), bytes(range(256)) * 351 + bytes(144))
    buffer = io.BytesIO()
    noise.save(buffer, format="PNG", compress_level=0)
    assert 64 * 1024 < len(buffer.getvalue()) < world.settings.max_logo_bytes
    response = world.client.put(
        f"/api/v1/companies/{world.alfa_id}/logo",
        files={"file": ("logo.png", buffer.getvalue(), "image/png")},
        headers=world.auth("anna"),
    )
    assert response.status_code == 204


# --------------------------------------------------------------------- image decoding ---


def test_jpeg_with_an_excessive_number_of_scans_is_rejected_before_decoding() -> None:
    crafted = JPEG_MAGIC + b"\xe0" + b"\x00" * 16 + b"\xff\xda\x00\x08" * 40 + b"\xff\xd9"
    with pytest.raises(InvalidImageError, match="scans"):
        sanitize_logo(crafted, max_bytes=512 * 1024)


def test_normal_progressive_jpeg_is_still_accepted() -> None:
    buffer = io.BytesIO()
    Image.new("RGB", (300, 120), (20, 90, 160)).save(buffer, format="JPEG", progressive=True)
    assert buffer.getvalue().count(b"\xff\xda") > 1
    assert sanitize_logo(buffer.getvalue(), max_bytes=512 * 1024).startswith(b"\x89PNG")


# ------------------------------------------------------------------- PDF integrity ---


def test_page_count_placeholder_in_user_text_is_printed_verbatim(world: World) -> None:
    invoice = world.create_invoice("anna", world.alfa_id, notes="Kwota do zwrotu: {nb}000 PLN")
    pdf = world.client.get(invoice["pdf_url"], headers=world.auth("anna")).content
    text = " ".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)
    assert "{nb}000 PLN" in text
    assert "1000 PLN" not in text
    assert "Strona 1/1" in text


# ------------------------------------------------------------------ authentication ---


def test_revoked_tokens_stay_on_the_deny_list_while_they_could_still_validate() -> None:
    now = 1_000_000
    token_expiry = now - 2  # expired, but still accepted thanks to the clock-skew leeway
    assert token_expiry + LEEWAY_SECONDS > now
    assert revocation_purge_cutoff(now) < token_expiry  # => not purged yet


def test_password_hashing_uses_owasp_argon2id_parameters() -> None:
    assert passwords.hash_password("Some-Long-Password-1").startswith("$argon2id$v=19$m=19456,t=2,p=1$")


def test_parallel_password_hashing_is_bounded(monkeypatch) -> None:
    active = 0
    peak = 0
    lock = threading.Lock()

    class SlowHasher:
        def verify(self, *_args: object) -> bool:
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return True

    monkeypatch.setattr(passwords, "_hasher", SlowHasher())
    threads = [threading.Thread(target=passwords.verify_password, args=("hash", "pw")) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert peak == MAX_PARALLEL_HASHES


def test_saturated_password_hasher_returns_503(world: World, monkeypatch) -> None:
    def busy(*_args: object) -> bool:
        raise PasswordHasherBusyError

    monkeypatch.setattr(auth_router, "verify_password", busy)
    response = world.client.post("/api/v1/auth/login", json={"username": "anna", "password": PASSWORD})
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "2"


# ------------------------------------------------------------------------- logging ---


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\u0085", "\r\n"])
def test_log_lines_cannot_be_split_by_user_input(separator: str) -> None:
    record = logging.makeLogRecord({"msg": "request", "levelno": 20, "levelname": "INFO"})
    record.path = f'/x{separator}{{"level": "CRITICAL", "msg": "forged"}}'
    line = JsonFormatter().format(record)
    assert line.isascii()
    assert len(line.splitlines()) == 1
    assert json.loads(line)["path"].startswith("/x")


def test_invoice_payload_size_fits_comfortably_under_the_json_limit(world: World) -> None:
    items = [
        {
            "description": "Ż" * 200,
            "quantity": "1",
            "unit": "szt.",
            "unit_price_net": "1.00",
            "vat_rate": "23",
        }
    ] * 50
    payload = invoice_payload(world.alfa_id, items=items, notes="Ą" * 1000)
    assert len(json.dumps(payload, ensure_ascii=False).encode()) < world.settings.max_request_bytes
    response = world.client.post("/api/v1/invoices", json=payload, headers=world.auth("anna"))
    assert response.status_code == 201
