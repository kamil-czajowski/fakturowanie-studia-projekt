"""Shared fixtures: an isolated app instance with two tenants (Alfa, Beta) per test."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import repositories as repo
from app.config import Settings
from app.db import connect, transaction
from app.main import create_app
from app.security.passwords import hash_password

PASSWORD = "Test-Only-Password-2026"  # test fixture credential, never used outside tests


@pytest.fixture(scope="session")
def password_hash() -> str:
    return hash_password(PASSWORD)


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "app_env": "test",
        "jwt_secret": secrets.token_urlsafe(48),
        "database_path": tmp_path / "invoices.db",
        "storage_dir": tmp_path / "pdf",
        "log_level": "WARNING",
        "_secrets_dir": None,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


def invoice_payload(company_id: str, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "company_id": company_id,
        "buyer": {
            "name": "Zażółć Gęślą Jaźń Sp. z o.o.",
            "nip": "1112223332",
            "address": "ul. Testowa 1\n00-001 Warszawa",
        },
        "items": [
            {
                "description": "Audyt bezpieczeństwa",
                "quantity": "2",
                "unit": "usł.",
                "unit_price_net": "1000.00",
                "vat_rate": "23",
            },
        ],
    }
    payload.update(overrides)
    return payload


@dataclass
class World:
    client: TestClient
    settings: Settings
    alfa_id: str
    beta_id: str
    user_ids: dict[str, str]
    _tokens: dict[str, str] = field(default_factory=dict)

    def token(self, username: str) -> str:
        if username not in self._tokens:
            response = self.client.post(
                "/api/v1/auth/login", json={"username": username, "password": PASSWORD}
            )
            assert response.status_code == 200, response.text
            self._tokens[username] = response.json()["access_token"]
        return self._tokens[username]

    def auth(self, username: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(username)}"}

    def create_invoice(self, username: str, company_id: str, **overrides: Any) -> dict[str, Any]:
        response = self.client.post(
            "/api/v1/invoices", json=invoice_payload(company_id, **overrides), headers=self.auth(username)
        )
        assert response.status_code == 201, response.text
        result: dict[str, Any] = response.json()
        return result

    def db(self) -> Any:
        return closing(connect(self.settings.database_path))


def build_world(settings: Settings, password_hash: str) -> Iterator[World]:
    app = create_app(settings)
    with TestClient(app) as client:
        alfa_id, beta_id = str(uuid.uuid4()), str(uuid.uuid4())
        user_ids = {name: str(uuid.uuid4()) for name in ("anna", "bartek", "celina")}
        with closing(connect(settings.database_path)) as conn, transaction(conn):
            repo.create_company(
                conn,
                company_id=alfa_id,
                name="Alfa Consulting Sp. z o.o.",
                nip="1234563218",
                address="ul. Marszałkowska 10\n00-001 Warszawa",
                bank_account="PL61109010140000071219812874",
            )
            repo.create_company(
                conn,
                company_id=beta_id,
                name="Beta Logistics S.A.",
                nip="9876543210",
                address="ul. Floriańska 5\n31-019 Kraków",
                bank_account=None,
            )
            for name, user_id in user_ids.items():
                repo.create_user(
                    conn, user_id=user_id, username=name, full_name=name.title(), password_hash=password_hash
                )
            repo.assign_user_to_company(conn, user_ids["anna"], alfa_id)
            repo.assign_user_to_company(conn, user_ids["bartek"], beta_id)
            repo.assign_user_to_company(conn, user_ids["celina"], alfa_id)
            repo.assign_user_to_company(conn, user_ids["celina"], beta_id)
        yield World(client=client, settings=settings, alfa_id=alfa_id, beta_id=beta_id, user_ids=user_ids)


@pytest.fixture
def world(settings: Settings, password_hash: str) -> Iterator[World]:
    yield from build_world(settings, password_hash)


@pytest.fixture
def make_world(tmp_path: Path, password_hash: str) -> Iterator[Callable[..., World]]:
    """Factory for worlds with custom settings (e.g. lower rate limits)."""
    generators: list[Iterator[World]] = []

    def factory(**overrides: Any) -> World:
        generator = build_world(make_settings(tmp_path / uuid.uuid4().hex, **overrides), password_hash)
        generators.append(generator)
        return next(generator)

    yield factory
    for generator in generators:
        generator.close()  # type: ignore[attr-defined]
