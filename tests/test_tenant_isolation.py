"""IDOR / Broken Object Level Authorization - the key attack vector of scenario 2.

"An accountant assigned to company A must not be able to access invoices of company B by
modifying a parameter in the URL."
"""

from __future__ import annotations

import io
import logging
import uuid

import pytest

from tests.conftest import World, invoice_payload


@pytest.fixture
def beta_invoice(world: World) -> dict:
    return world.create_invoice("bartek", world.beta_id)


def test_cannot_read_invoice_of_another_company(world: World, beta_invoice: dict) -> None:
    response = world.client.get(f"/api/v1/invoices/{beta_invoice['id']}", headers=world.auth("anna"))
    assert response.status_code == 404


def test_cannot_download_pdf_of_another_company(world: World, beta_invoice: dict) -> None:
    response = world.client.get(beta_invoice["pdf_url"], headers=world.auth("anna"))
    assert response.status_code == 404
    assert not response.content.startswith(b"%PDF")


def test_foreign_and_nonexistent_invoices_are_indistinguishable(world: World, beta_invoice: dict) -> None:
    headers = world.auth("anna")
    foreign = world.client.get(f"/api/v1/invoices/{beta_invoice['id']}", headers=headers)
    missing = world.client.get(f"/api/v1/invoices/{uuid.uuid4()}", headers=headers)
    assert foreign.status_code == missing.status_code == 404
    assert foreign.json()["detail"] == missing.json()["detail"]


def test_list_never_contains_foreign_invoices(world: World, beta_invoice: dict) -> None:
    world.create_invoice("anna", world.alfa_id)
    listing = world.client.get("/api/v1/invoices", headers=world.auth("anna")).json()
    assert listing["total"] == 1
    assert {item["company"]["id"] for item in listing["items"]} == {world.alfa_id}


def test_filtering_by_foreign_company_is_denied(world: World, beta_invoice: dict) -> None:
    response = world.client.get(
        "/api/v1/invoices", params={"company_id": world.beta_id}, headers=world.auth("anna")
    )
    assert response.status_code == 404


def test_cannot_issue_invoice_on_behalf_of_another_company(world: World) -> None:
    response = world.client.post(
        "/api/v1/invoices", json=invoice_payload(world.beta_id), headers=world.auth("anna")
    )
    assert response.status_code == 404
    listing = world.client.get("/api/v1/invoices", headers=world.auth("bartek")).json()
    assert listing["total"] == 0


def test_cannot_read_or_modify_another_company(world: World) -> None:
    headers = world.auth("anna")
    assert world.client.get(f"/api/v1/companies/{world.beta_id}", headers=headers).status_code == 404
    upload = world.client.put(
        f"/api/v1/companies/{world.beta_id}/logo",
        files={"file": ("logo.png", io.BytesIO(b"\x89PNG\r\n\x1a\n"), "image/png")},
        headers=headers,
    )
    assert upload.status_code == 404
    delete = world.client.delete(f"/api/v1/companies/{world.beta_id}/logo", headers=headers)
    assert delete.status_code == 404
    companies = world.client.get("/api/v1/companies", headers=headers).json()
    assert [company["id"] for company in companies] == [world.alfa_id]


def test_multi_company_accountant_sees_both_tenants(world: World, beta_invoice: dict) -> None:
    alfa_invoice = world.create_invoice("anna", world.alfa_id)
    headers = world.auth("celina")
    for invoice in (alfa_invoice, beta_invoice):
        assert world.client.get(f"/api/v1/invoices/{invoice['id']}", headers=headers).status_code == 200
        assert world.client.get(invoice["pdf_url"], headers=headers).status_code == 200


def test_revoked_assignment_takes_effect_immediately(world: World) -> None:
    invoice = world.create_invoice("celina", world.beta_id)
    headers = world.auth("celina")
    with world.db() as conn:
        conn.execute(
            "DELETE FROM user_companies WHERE user_id = ? AND company_id = ?",
            (world.user_ids["celina"], world.beta_id),
        )
    # The same (still valid) token no longer grants access - authorization is not in the JWT.
    assert world.client.get(f"/api/v1/invoices/{invoice['id']}", headers=headers).status_code == 404


def test_cross_tenant_attempts_are_logged(world: World, beta_invoice: dict, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="invoice.security"):
        world.client.get(f"/api/v1/invoices/{beta_invoice['id']}", headers=world.auth("anna"))
    events = [record for record in caplog.records if getattr(record, "event", None) == "authz.denied"]
    assert events
    assert events[0].resource_id == beta_invoice["id"]
    assert events[0].user_id == world.user_ids["anna"]


def test_identifiers_are_random_uuids_not_sequential_integers(world: World) -> None:
    first = world.create_invoice("anna", world.alfa_id)
    second = world.create_invoice("anna", world.alfa_id)
    assert uuid.UUID(first["id"]).version == 4
    assert uuid.UUID(second["id"]).version == 4
    assert world.client.get("/api/v1/invoices/1", headers=world.auth("anna")).status_code == 422


@pytest.mark.parametrize(
    "field",
    [
        {"number": "FV/1999/01/0001"},
        {"total_gross": "0.01"},
        {"created_by": "someone-else"},
        {"status": "paid"},
        {"is_approved": True},
        {"pdf_file": "../../etc/passwd"},
        {"seller": {"name": "Evil Corp"}},
    ],
)
def test_mass_assignment_of_server_controlled_fields_is_rejected(world: World, field: dict) -> None:
    response = world.client.post(
        "/api/v1/invoices", json=invoice_payload(world.alfa_id, **field), headers=world.auth("anna")
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "extra_forbidden"
