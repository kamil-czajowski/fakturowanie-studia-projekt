"""KSeF integration: FA(3) mapping, queueing, tenant isolation, sending, retries, failures."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx2
import pytest
from lxml import etree
from pydantic import ValidationError

from app import __main__ as cli
from app import config
from app import repositories as repo
from app.config import WorkerSettings
from app.db import connect, init_db
from app.ksef import fa3
from app.ksef.client import KsefClient, KsefError
from app.ksef.worker import KsefWorker
from app.schemas import validate_nip
from app.seed import random_nip
from tests.conftest import World, make_settings
from tests.fake_ksef import FA, FakeKsef

EXEMPTION = "art. 43 ust. 1 pkt 37 ustawy o VAT"


@pytest.fixture
def ksef_world(make_world: Callable[..., World]) -> World:
    return make_world(ksef_env="test")


def queue(world: World, invoice_id: str, username: str = "anna") -> dict[str, Any]:
    response = world.client.post(f"/api/v1/invoices/{invoice_id}/ksef", headers=world.auth(username))
    assert response.status_code == 202, response.text
    result: dict[str, Any] = response.json()
    return result


def ksef_status(world: World, invoice_id: str, username: str = "anna") -> dict[str, Any]:
    response = world.client.get(f"/api/v1/invoices/{invoice_id}/ksef", headers=world.auth(username))
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def run_worker(world: World, fake: FakeKsef) -> int:
    client = KsefClient("test", transport=fake.transport, sleep=lambda _: None)
    with world.db() as conn:
        return KsefWorker(conn, client, "test").run_once()


def make_due(world: World) -> None:
    with world.db() as conn:
        conn.execute("UPDATE ksef_submissions SET next_attempt_at = '2000-01-01T00:00:00+00:00'")


def stored_xml(world: World, invoice_id: str) -> etree._Element:
    with world.db() as conn:
        return etree.fromstring(repo.get_ksef_submission(conn, invoice_id)["xml"])


# ------------------------------------------------------------------- FA(3) mapping ---


def test_fa3_contains_the_invoice_data(ksef_world: World) -> None:
    sold = date.today() - timedelta(days=3)
    invoice = ksef_world.create_invoice(
        "anna",
        ksef_world.alfa_id,
        sale_date=sold.isoformat(),
        notes="Linia 1\nLinia 2",
        vat_exemption_basis=EXEMPTION,
        items=[
            {"description": "Audyt <IT> & test", "quantity": "1.5", "unit_price_net": "100.00"},
            {"description": "Książka", "quantity": "2", "unit_price_net": "10.00", "vat_rate": "5"},
            {"description": "Dostawa", "quantity": "1", "unit_price_net": "30.00", "vat_rate": "8"},
            {"description": "Eksponat", "quantity": "1", "unit_price_net": "40.00", "vat_rate": "0"},
            {"description": "Ubezpieczenie", "quantity": "1", "unit_price_net": "50.00", "vat_rate": "zw"},
        ],
    )
    queue(ksef_world, invoice["id"])
    root = stored_xml(ksef_world, invoice["id"])

    def text(path: str) -> str | None:
        return root.findtext("/".join(FA + step for step in path.split("/")))

    assert text("Podmiot1/DaneIdentyfikacyjne/NIP") == "1234563218"
    assert text("Podmiot1/Adres/AdresL1") == "ul. Marszałkowska 10"
    assert text("Podmiot1/Adres/AdresL2") == "00-001 Warszawa"
    assert text("Podmiot2/DaneIdentyfikacyjne/NIP") == "1112223332"
    assert text("Fa/P_2") == invoice["number"]
    assert text("Fa/P_6") == sold.isoformat()
    sums = {tag: text(f"Fa/{tag}") for tag in ("P_13_1", "P_14_1", "P_13_2", "P_14_2", "P_13_3", "P_14_3")}
    assert sums == {
        "P_13_1": "150.00",
        "P_14_1": "34.50",
        "P_13_2": "30.00",
        "P_14_2": "2.40",
        "P_13_3": "20.00",
        "P_14_3": "1.00",
    }
    assert (text("Fa/P_13_6_1"), text("Fa/P_13_7")) == ("40.00", "50.00")
    assert text("Fa/P_15") == invoice["totals"]["gross"] == "327.90"
    assert text("Fa/Adnotacje/Zwolnienie/P_19A") == EXEMPTION
    assert [row.findtext(FA + "P_12") for row in root.iter(FA + "FaWiersz")] == ["23", "5", "8", "0 KR", "zw"]
    assert text("Fa/FaWiersz/P_7") == "Audyt <IT> & test"
    assert text("Fa/Platnosc/RachunekBankowy/NrRB") == "PL61109010140000071219812874"
    assert text("Stopka/Informacje/StopkaFaktury") == "Linia 1\nLinia 2"


def test_fa3_for_a_consumer_paying_cash(ksef_world: World) -> None:
    buyer = {"name": "Jan Kowalski", "address": "ul. Polna 3"}
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id, buyer=buyer, payment_method="cash")
    queue(ksef_world, invoice["id"])
    root = stored_xml(ksef_world, invoice["id"])
    assert root.findtext(f".//{FA}Podmiot2//{FA}BrakID") == "1"
    assert root.find(f".//{FA}Podmiot2//{FA}AdresL2") is None
    assert root.findtext(f".//{FA}FormaPlatnosci") == "1"
    assert root.find(f".//{FA}RachunekBankowy") is None
    assert root.find(f".//{FA}P_6") is None  # same as the issue date
    assert root.findtext(f".//{FA}P_19N") == "1"


def test_data_outside_the_schema_is_refused_without_echoing_it(ksef_world: World) -> None:
    # Valid checksum, but FA(3) does not allow a tax number starting with 0.
    buyer = {"name": "Firma", "nip": "0000000000", "address": "ul. Polna 3"}
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id, buyer=buyer)
    response = ksef_world.client.post(
        f"/api/v1/invoices/{invoice['id']}/ksef", headers=ksef_world.auth("anna")
    )
    assert response.status_code == 422
    assert response.json()["detail"].endswith("field(s): NIP")


def test_schema_resolver_never_leaves_the_bundled_files() -> None:
    parser = etree.XMLParser(no_network=True)
    parser.resolvers.add(fa3._LocalSchemaResolver())
    schema = (
        b'<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">'
        b'<xs:include schemaLocation="http://169.254.169.254/evil.xsd"/></xs:schema>'
    )
    with pytest.raises((etree.XMLSchemaParseError, ValueError)):
        etree.XMLSchema(etree.fromstring(schema, parser))


# ---------------------------------------------------------------- exemption basis ---


def test_exempt_items_need_a_legal_basis_when_ksef_is_enabled(ksef_world: World) -> None:
    items = [{"description": "Szkolenie", "quantity": "1", "unit_price_net": "10", "vat_rate": "zw"}]
    payload = {
        "company_id": ksef_world.alfa_id,
        "buyer": {"name": "Jan", "address": "ul. Polna 3"},
        "items": items,
    }
    refused = ksef_world.client.post("/api/v1/invoices", json=payload, headers=ksef_world.auth("anna"))
    assert refused.status_code == 422
    assert "vat_exemption_basis" in refused.json()["detail"]


def test_invoice_issued_without_a_basis_cannot_be_queued(ksef_world: World) -> None:
    items = [{"description": "Szkolenie", "quantity": "1", "unit_price_net": "10", "vat_rate": "zw"}]
    invoice = ksef_world.create_invoice(
        "anna", ksef_world.alfa_id, items=items, vat_exemption_basis=EXEMPTION
    )
    with ksef_world.db() as conn:  # an invoice from before the integration was enabled
        conn.execute("UPDATE invoices SET vat_exemption_basis = NULL")
    response = ksef_world.client.post(
        f"/api/v1/invoices/{invoice['id']}/ksef", headers=ksef_world.auth("anna")
    )
    assert response.status_code == 422
    assert "vat_exemption_basis" in response.json()["detail"]


def test_basis_without_exempt_items_is_refused(world: World) -> None:
    payload = {
        "company_id": world.alfa_id,
        "buyer": {"name": "Jan", "address": "ul. Polna 3"},
        "items": [{"description": "Usługa", "quantity": "1", "unit_price_net": "10"}],
        "vat_exemption_basis": EXEMPTION,
    }
    response = world.client.post("/api/v1/invoices", json=payload, headers=world.auth("anna"))
    assert response.status_code == 422


# ------------------------------------------------------------------ API and access ---


def test_disabled_by_default(world: World) -> None:
    invoice = world.create_invoice("anna", world.alfa_id)
    url = f"/api/v1/invoices/{invoice['id']}/ksef"
    assert world.client.post(url, headers=world.auth("anna")).status_code == 409
    assert world.client.get(url, headers=world.auth("anna")).status_code == 404


def test_other_tenants_cannot_send_or_read(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    run_worker(ksef_world, FakeKsef())
    url = f"/api/v1/invoices/{invoice['id']}/ksef"
    intruder = ksef_world.auth("bartek")
    assert ksef_world.client.post(url, headers=intruder).status_code == 404
    assert ksef_world.client.get(url, headers=intruder).status_code == 404
    assert ksef_world.client.get(f"{url}/upo", headers=intruder).status_code == 404
    assert ksef_world.client.get(url).status_code == 401


def test_submission_query_is_scoped_to_the_users_companies(ksef_world: World) -> None:
    # The endpoints check access to the invoice first; the query must be safe on its own too.
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    with ksef_world.db() as conn:
        for username, visible in (("anna", True), ("celina", True), ("bartek", False)):
            row = repo.get_ksef_submission_for_user(conn, invoice["id"], ksef_world.user_ids[username])
            assert (row is not None) is visible


def test_queueing_twice_keeps_the_same_document(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    assert queue(ksef_world, invoice["id"])["status"] == "pending"
    with ksef_world.db() as conn:
        before = repo.get_ksef_submission(conn, invoice["id"])["xml"]
        conn.execute("UPDATE ksef_submissions SET attempts = 3")
    queue(ksef_world, invoice["id"])
    with ksef_world.db() as conn:
        row = repo.get_ksef_submission(conn, invoice["id"])
    assert row["xml"] == before
    assert row["attempts"] == 3


def test_queueing_is_rate_limited(make_world: Callable[..., World]) -> None:
    world = make_world(ksef_env="test", write_max_per_minute=1)
    invoice = world.create_invoice("anna", world.alfa_id)
    queue(world, invoice["id"])
    url = f"/api/v1/invoices/{invoice['id']}/ksef"
    assert world.client.post(url, headers=world.auth("anna")).status_code == 429


# ------------------------------------------------------------------------- sending ---


def test_invoice_is_sent_and_confirmed(ksef_world: World) -> None:
    fake = FakeKsef()
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    assert run_worker(ksef_world, fake) == 1

    result = ksef_status(ksef_world, invoice["id"])
    assert result["status"] == "accepted"
    assert result["environment"] == "test"
    assert result["ksef_number"] in fake.documents
    assert result["error"] is None
    today = f"{date.today():%d-%m-%Y}"
    prefix = f"https://qr-test.ksef.mf.gov.pl/invoice/1234563218/{today}/"
    assert result["verification_url"].startswith(prefix)
    assert len(result["verification_url"].removeprefix(prefix)) == 43  # SHA-256, base64url, unpadded

    upo = ksef_world.client.get(result["upo_url"], headers=ksef_world.auth("anna"))
    assert upo.content == b"<Potwierdzenie/>"
    assert upo.headers["content-type"] == "application/xml"
    assert (fake.closed_sessions, fake.logged_out) == (1, 1)
    assert run_worker(ksef_world, fake) == 0  # nothing left to do


def test_each_company_uses_its_own_login(ksef_world: World) -> None:
    fake = FakeKsef()
    for company in (ksef_world.alfa_id, ksef_world.beta_id):
        for _ in range(2):
            queue(ksef_world, ksef_world.create_invoice("celina", company)["id"], "celina")
    assert run_worker(ksef_world, fake) == 4  # the fake checks seller NIP == login NIP
    assert len(fake.documents) == 4
    assert fake.requests.count("POST /auth/challenge") == 2
    assert fake.requests.count("POST /sessions/online") == 2


def test_rejected_invoice_shows_the_reason_and_can_be_queued_again(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    run_worker(ksef_world, FakeKsef(invoice_status=lambda _: (450, "Błąd weryfikacji semantyki")))
    result = ksef_status(ksef_world, invoice["id"])
    assert result["status"] == "rejected"
    assert "450: Błąd weryfikacji semantyki" in result["error"]
    assert result["verification_url"] is None

    again = queue(ksef_world, invoice["id"])
    assert (again["status"], again["error"]) == ("pending", None)
    run_worker(ksef_world, FakeKsef())
    assert ksef_status(ksef_world, invoice["id"])["status"] == "accepted"


def test_upo_is_not_available_before_acceptance(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    url = f"/api/v1/invoices/{invoice['id']}/ksef/upo"
    assert ksef_world.client.get(url, headers=ksef_world.auth("anna")).status_code == 404


# ------------------------------------------------------------- failures and retries ---


def test_outage_postpones_and_later_succeeds(ksef_world: World) -> None:
    def down(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("no route", request=request)

    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    run_worker(ksef_world, FakeKsef(outage=down))
    result = ksef_status(ksef_world, invoice["id"])
    assert result["status"] == "pending"
    assert result["error"] == "KSeF is unreachable (ConnectError)"
    assert run_worker(ksef_world, FakeKsef()) == 0  # not due yet
    make_due(ksef_world)
    run_worker(ksef_world, FakeKsef())
    assert ksef_status(ksef_world, invoice["id"])["status"] == "accepted"


def test_retry_after_header_is_respected(ksef_world: World) -> None:
    limited = httpx2.Response(429, headers={"Retry-After": "900"})
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    run_worker(ksef_world, FakeKsef(outage=lambda _: limited))
    with ksef_world.db() as conn:
        due = conn.execute("SELECT next_attempt_at FROM ksef_submissions").fetchone()[0]
    assert datetime.fromisoformat(due) > datetime.now(UTC) + timedelta(seconds=850)


def test_crash_after_sending_does_not_register_the_invoice_twice(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    fake = FakeKsef(invoice_status=lambda _: (440, "Duplikat faktury"))
    with ksef_world.db() as conn:
        original = "1234563218-20261212-0000000000AA-01"
        fake.register(original, repo.get_ksef_submission(conn, invoice["id"])["xml"])
    run_worker(ksef_world, fake)
    result = ksef_status(ksef_world, invoice["id"])
    assert (result["status"], result["ksef_number"]) == ("accepted", original)
    assert result["upo_url"] is not None


def test_duplicate_number_of_a_different_document_is_rejected(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    fake = FakeKsef(invoice_status=lambda _: (440, "Duplikat faktury"))
    fake.register("1234563218-20261212-0000000000AA-01", b"<someone-elses-invoice/>")
    run_worker(ksef_world, fake)
    result = ksef_status(ksef_world, invoice["id"])
    assert (result["status"], result["ksef_number"]) == ("rejected", None)


def test_internal_ksef_failure_sends_the_invoice_again(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    run_worker(ksef_world, FakeKsef(invoice_status=lambda _: (550, "Operacja anulowana")))
    result = ksef_status(ksef_world, invoice["id"])
    assert result["status"] == "pending"
    assert "550" in result["error"]


def test_slow_processing_is_checked_again_without_resending(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    fake = FakeKsef(polls_before_result=25)
    run_worker(ksef_world, fake)
    assert ksef_status(ksef_world, invoice["id"])["status"] == "sent"
    make_due(ksef_world)
    run_worker(ksef_world, fake)
    assert ksef_status(ksef_world, invoice["id"])["status"] == "accepted"
    assert sum(request.endswith("/invoices") for request in fake.requests) == 1


def test_one_broken_invoice_does_not_block_the_others(ksef_world: World) -> None:
    ids = [ksef_world.create_invoice("anna", ksef_world.alfa_id)["id"] for _ in range(3)]
    for invoice_id in ids:
        queue(ksef_world, invoice_id)
    refused = httpx2.Response(
        400,
        json={"title": "Bad Request", "errors": [{"code": 21405, "description": "Błąd", "details": ["x"]}]},
    )
    posted: list[str] = []

    def outage(request: httpx2.Request) -> httpx2.Response | None:
        path = request.url.path
        if request.method == "POST" and path.endswith("/invoices"):
            posted.append(path)
            return refused if len(posted) == 1 else None
        if request.method == "GET" and path.endswith("20261213-EE-0000000000"):
            return httpx2.Response(404)
        return None

    run_worker(ksef_world, FakeKsef(outage=outage))
    results = [ksef_status(ksef_world, invoice_id) for invoice_id in ids]
    assert [result["status"] for result in results] == ["rejected", "sent", "accepted"]
    assert results[0]["error"] == "HTTP 400 Bad Request 21405 Błąd x"


def test_missing_upo_is_fetched_in_the_next_round(ksef_world: World) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    no_upo = FakeKsef(
        outage=lambda request: httpx2.Response(503) if request.url.path.endswith("/upo") else None
    )
    run_worker(ksef_world, no_upo)
    result = ksef_status(ksef_world, invoice["id"])
    assert (result["status"], result["upo_url"]) == ("accepted", None)
    make_due(ksef_world)
    run_worker(ksef_world, FakeKsef())
    assert ksef_status(ksef_world, invoice["id"])["upo_url"] is not None


@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(200, content=b"not json"),
        httpx2.Response(200, json={}),
        httpx2.Response(302, headers={"Location": "http://169.254.169.254/"}),
        httpx2.Response(200, content=b"x" * (5 * 1024 * 1024 + 1)),
    ],
    ids=["not-json", "missing-field", "redirect", "too-large"],
)
def test_unexpected_responses_only_postpone(ksef_world: World, response: httpx2.Response) -> None:
    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    fake = FakeKsef(outage=lambda _: response)
    run_worker(ksef_world, fake)
    assert ksef_status(ksef_world, invoice["id"])["status"] == "pending"
    assert fake.requests == ["POST /auth/challenge"]  # in particular, the redirect is not followed


def test_identifiers_from_responses_cannot_rewrite_the_url() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/challenge"):
            return httpx2.Response(200, json={"challenge": "c"})
        return httpx2.Response(
            202, json={"referenceNumber": "../../tokens?x=1", "authenticationToken": {"token": "t"}}
        )

    client = KsefClient("test", transport=httpx2.MockTransport(handler))
    with pytest.raises(KsefError, match="unexpected identifier"), client.login("1234563218"):
        pass


def test_failed_login_is_reported(ksef_world: World) -> None:
    def outage(request: httpx2.Request) -> httpx2.Response | None:
        if "/auth/rev2/" in request.url.path:
            return httpx2.Response(200, json={"status": {"code": 415, "description": "Brak uprawnień"}})
        return None

    invoice = ksef_world.create_invoice("anna", ksef_world.alfa_id)
    queue(ksef_world, invoice["id"])
    run_worker(ksef_world, FakeKsef(outage=outage))
    result = ksef_status(ksef_world, invoice["id"])
    assert (result["status"], result["error"]) == ("pending", "KSeF login failed - 415: Brak uprawnień")


# ------------------------------------------------------ configuration, CLI, schema ---


def test_test_environment_is_forbidden_in_production(tmp_path) -> None:
    with pytest.raises(ValidationError, match="must not be used in production"):
        make_settings(tmp_path, app_env="production", ksef_env="test")


def test_production_ksef_cannot_be_configured(tmp_path) -> None:
    with pytest.raises(ValidationError):
        make_settings(tmp_path, ksef_env="prod")


def test_worker_does_not_need_the_jwt_secret(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("INVOICE_JWT_SECRET", raising=False)
    monkeypatch.setenv("INVOICE_APP_ENV", "test")
    assert "jwt_secret" not in WorkerSettings().model_dump()


def test_worker_command(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(config, "SECRETS_DIR", tmp_path / "none")
    monkeypatch.setattr("app.ksef.worker.signal.signal", lambda *_: None)  # keep pytest's handlers
    monkeypatch.setenv("INVOICE_APP_ENV", "test")
    monkeypatch.setenv("INVOICE_DATABASE_PATH", str(tmp_path / "worker.db"))
    with pytest.raises(SystemExit, match="disabled"):
        cli.main(["ksef-worker", "--once"])
    monkeypatch.setenv("INVOICE_KSEF_ENV", "test")
    assert cli.main(["ksef-worker", "--once"]) == 0  # empty queue: no connection is made


def test_old_database_gets_the_new_column(tmp_path) -> None:
    path = tmp_path / "old.db"
    init_db(path)
    with closing(connect(path)) as conn:
        conn.execute("ALTER TABLE invoices DROP COLUMN vat_exemption_basis")
    init_db(path)
    init_db(path)  # idempotent
    with closing(connect(path)) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(invoices)")}
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO ksef_submissions (invoice_id, environment, status, xml, next_attempt_at, "
                "requested_by, updated_at) VALUES ('x', 'test', 'bogus', x'00', '', 'u', '')"
            )
    assert "vat_exemption_basis" in columns


def test_random_tax_numbers_are_valid() -> None:
    numbers = {random_nip() for _ in range(200)}
    assert len(numbers) > 190
    assert all(validate_nip(number) == number and "0" not in number[:3] for number in numbers)
