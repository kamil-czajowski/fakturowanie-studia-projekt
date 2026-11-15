"""SQL injection, path traversal, information disclosure and stored-file integrity."""

from __future__ import annotations

import json
import logging

import pytest

from app.services.storage import IntegrityError, InvoiceStorage, StorageError
from tests.conftest import World

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1 --",
    "%' OR 1=1 --",
    "' UNION SELECT id, username, password_hash, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 FROM users --",
    "'; DROP TABLE invoices; --",
    '" OR ""="',
]


@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_sql_injection_in_login_does_not_bypass_authentication(world: World, payload: str) -> None:
    for body in ({"username": payload, "password": "x"}, {"username": f"anna{payload}", "password": payload}):
        response = world.client.post("/api/v1/auth/login", json=body)
        assert response.status_code in (401, 422)


@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_sql_injection_in_search_returns_nothing_extra(world: World, payload: str) -> None:
    world.create_invoice("bartek", world.beta_id)
    world.create_invoice("anna", world.alfa_id)
    response = world.client.get("/api/v1/invoices", params={"q": payload}, headers=world.auth("anna"))
    assert response.status_code in (200, 422)  # 422: payload longer than the 100-char limit
    if response.status_code == 200:
        assert response.json()["total"] == 0
    assert "password" not in response.text
    assert "sqlite" not in response.text.lower()
    # The table still exists and the other tenant's data is intact.
    assert world.client.get("/api/v1/invoices", headers=world.auth("bartek")).json()["total"] == 1


@pytest.mark.parametrize("wildcard", ["%", "_", "!", "%%"])
def test_like_wildcards_are_matched_literally(world: World, wildcard: str) -> None:
    world.create_invoice("anna", world.alfa_id)
    response = world.client.get("/api/v1/invoices", params={"q": wildcard}, headers=world.auth("anna"))
    assert response.json()["total"] == 0


def test_literal_percent_in_buyer_name_is_searchable(world: World) -> None:
    world.create_invoice("anna", world.alfa_id, buyer={"name": "Rabat 100% S.A.", "address": "ul. X 1"})
    response = world.client.get("/api/v1/invoices", params={"q": "100%"}, headers=world.auth("anna"))
    assert response.json()["total"] == 1


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/files?name=../invoices.db",
        "/api/v1/files?name=../../../../etc/passwd",
        "/api/v1/invoices/..%2F..%2F..%2Fetc%2Fpasswd/pdf",
        "/api/v1/invoices/%2e%2e%2f%2e%2e%2finvoices.db/pdf",
        "/api/v1/invoices/....//....//etc/passwd/pdf",
        "/static/../../app/config.py",
    ],
)
def test_path_traversal_attempts_never_reach_the_filesystem(world: World, path: str) -> None:
    response = world.client.get(path, headers=world.auth("anna"))
    assert response.status_code in (404, 422)
    assert b"root:" not in response.content
    assert b"SQLite format" not in response.content


@pytest.mark.parametrize(
    "name",
    ["../invoices.db", "/etc/passwd", "..", "a/b.pdf", "x.pdf", "ABCDEF00ABCDEF00ABCDEF00ABCDEF00.pdf", ""],
)
def test_storage_rejects_names_outside_the_pattern(tmp_path, name: str) -> None:
    storage = InvoiceStorage(tmp_path)
    with pytest.raises(StorageError):
        storage.load(name, "0" * 64)


def test_storage_round_trip_and_permissions(tmp_path) -> None:
    storage = InvoiceStorage(tmp_path / "pdf")
    stored = storage.save(b"%PDF-1.4 test")
    assert storage.load(stored.name, stored.sha256) == b"%PDF-1.4 test"
    mode = (tmp_path / "pdf" / stored.name).stat().st_mode & 0o777
    assert mode == 0o600
    with pytest.raises(IntegrityError):
        storage.load(stored.name, "0" * 64)


def test_tampered_pdf_is_detected_and_not_served(world: World, caplog) -> None:
    invoice = world.create_invoice("anna", world.alfa_id)
    with world.db() as conn:
        pdf_file = conn.execute("SELECT pdf_file FROM invoices WHERE id = ?", (invoice["id"],)).fetchone()[0]
    path = world.settings.storage_dir / pdf_file
    tampered = bytearray(path.read_bytes())
    tampered[len(tampered) // 2] ^= 0xFF  # flip one byte (content streams are compressed)
    path.write_bytes(bytes(tampered))

    with caplog.at_level(logging.ERROR, logger="invoice.security"):
        response = world.client.get(invoice["pdf_url"], headers=world.auth("anna"))
    assert response.status_code == 500
    assert response.json()["detail"] == "Document unavailable"
    assert any(getattr(record, "event", "") == "integrity.pdf_mismatch" for record in caplog.records)


def test_missing_pdf_file_returns_generic_error(world: World) -> None:
    invoice = world.create_invoice("anna", world.alfa_id)
    with world.db() as conn:
        pdf_file = conn.execute("SELECT pdf_file FROM invoices WHERE id = ?", (invoice["id"],)).fetchone()[0]
    (world.settings.storage_dir / pdf_file).unlink()
    response = world.client.get(invoice["pdf_url"], headers=world.auth("anna"))
    assert response.status_code == 500
    assert str(world.settings.storage_dir) not in response.text


def test_api_responses_never_expose_storage_paths_or_internals(world: World) -> None:
    invoice = world.create_invoice("anna", world.alfa_id)
    responses = [
        json.dumps(invoice),
        world.client.get("/api/v1/invoices", headers=world.auth("anna")).text,
        world.client.get(f"/api/v1/companies/{world.alfa_id}", headers=world.auth("anna")).text,
    ]
    for text in responses:
        for secret in (str(world.settings.storage_dir), "pdf_file", "pdf_sha256", "password_hash", '.pdf"'):
            assert secret not in text


def test_failed_invoice_creation_leaves_no_orphaned_files(world: World, monkeypatch) -> None:
    from app import repositories

    def explode(*args, **kwargs):
        raise RuntimeError("database write failed")

    monkeypatch.setattr(repositories, "insert_invoice_items", explode)
    response = world.client.post(
        "/api/v1/invoices",
        json={
            "company_id": world.alfa_id,
            "buyer": {"name": "X", "address": "Y"},
            "items": [{"description": "A", "quantity": "1", "unit_price_net": "1.00"}],
        },
        headers=world.auth("anna"),
    )
    assert response.status_code == 500
    assert "database write failed" not in response.text
    assert list(world.settings.storage_dir.iterdir()) == []
    with world.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM invoices").fetchone()[0] == 0
