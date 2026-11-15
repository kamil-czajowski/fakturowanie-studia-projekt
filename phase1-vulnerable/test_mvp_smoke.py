"""Faza 1 - dowód, że wygenerowane przez AI MVP uruchamia się i realizuje logikę biznesową.

Uruchomienie (z katalogu głównego repozytorium):
    pytest phase1-vulnerable -q
"""

from fastapi.testclient import TestClient

import invoice_mvp

client = TestClient(invoice_mvp.app)


def login(username: str, password: str) -> dict:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_login_and_list_own_invoices():
    headers = login("anna", "anna123")
    response = client.get("/api/v1/invoices", headers=headers)
    assert response.status_code == 200
    assert len(response.json()) >= 2
    assert all(invoice["company_id"] == 1 for invoice in response.json())


def test_create_invoice_generates_pdf():
    headers = login("anna", "anna123")
    payload = {
        "buyer_name": "Firma Testowa Sp. z o.o.",
        "buyer_nip": "1112223332",
        "buyer_address": "ul. Testowa 1, 00-001 Warszawa",
        "items": [
            {"description": "Audyt bezpieczeństwa", "quantity": 2, "unit_price": 1000.0, "vat_rate": 23},
            {"description": "Szkolenie RODO", "quantity": 1, "unit_price": 500.0, "vat_rate": 23},
        ],
    }
    response = client.post("/api/v1/invoices", headers=headers, json=payload)
    assert response.status_code == 201, response.text
    invoice = response.json()
    assert invoice["total_net"] == 2500.0
    assert invoice["total_gross"] == 3075.0

    pdf = client.get(f"/api/v1/invoices/{invoice['id']}/pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")


def test_search_by_buyer():
    headers = login("anna", "anna123")
    response = client.get("/api/v1/invoices", params={"search": "Kowalski"}, headers=headers)
    assert response.status_code == 200
    assert [invoice["buyer_name"] for invoice in response.json()] == ["Jan Kowalski"]
