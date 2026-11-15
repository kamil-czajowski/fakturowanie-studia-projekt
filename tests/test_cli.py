"""Management CLI (container entrypoint): tenants, users, assignments, health check."""

from __future__ import annotations

import io
import socket

import pytest
from fastapi.testclient import TestClient

from app import __main__ as cli
from app import config
from app.main import create_app

CLI_PASSWORD = "Cli-Test-Password-2026"


@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    monkeypatch.setenv("INVOICE_APP_ENV", "test")
    monkeypatch.setenv("INVOICE_JWT_SECRET", "cli-test-secret-0123456789-abcdefghijklmnop")
    monkeypatch.setenv("INVOICE_DATABASE_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("INVOICE_STORAGE_DIR", str(tmp_path / "pdf"))
    monkeypatch.setenv("INVOICE_LOG_LEVEL", "WARNING")
    monkeypatch.setattr(config, "SECRETS_DIR", tmp_path / "no-secrets")
    config.get_settings.cache_clear()
    yield
    config.get_settings.cache_clear()


def test_tenant_and_user_management_flow(cli_env, monkeypatch, capsys) -> None:
    assert cli.main(["init-db"]) == 0
    assert (
        cli.main(
            [
                "create-company",
                "--name",
                "Gamma S.A.",
                "--nip",
                "111-222-33-32",
                "--address-line",
                "ul. Długa 1",
                "--address-line",
                "80-827 Gdańsk",
                "--bank-account",
                "PL61 1090 1014 0000 0712 1981 2874",
            ]
        )
        == 0
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(CLI_PASSWORD + "\n"))
    assert cli.main(["create-user", "--username", "dorota", "--full-name", "Dorota", "--password-stdin"]) == 0
    assert cli.main(["assign", "--username", "dorota", "--nip", "1112223332"]) == 0
    assert "dorota assigned to Gamma S.A." in capsys.readouterr().out

    with TestClient(create_app()) as client:
        login = client.post("/api/v1/auth/login", json={"username": "dorota", "password": CLI_PASSWORD})
        assert login.status_code == 200
        me = client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {login.json()['access_token']}"}
        )
        assert [company["name"] for company in me.json()["companies"]] == ["Gamma S.A."]


def test_short_passwords_are_refused(cli_env, monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("tooshort\n"))
    with pytest.raises(SystemExit, match="characters"):
        cli.main(["create-user", "--username", "eve", "--full-name", "Eve", "--password-stdin"])


def test_invalid_company_data_is_refused(cli_env) -> None:
    with pytest.raises(SystemExit, match="NIP"):
        cli.main(["create-company", "--name", "X", "--nip", "1234567890", "--address-line", "Y"])


@pytest.mark.parametrize(
    "argv",
    [
        ["create-user", "--username", "evil\u202euser", "--full-name", "Eve", "--password-stdin"],
        ["create-user", "--username", "x", "--full-name", "Eve", "--password-stdin"],
        ["create-user", "--username", "eve", "--full-name", "Eve\nAdmin", "--password-stdin"],
        ["create-company", "--name", "Firma\u202eAZ", "--nip", "1234563218", "--address-line", "Y"],
        ["create-company", "--name", "Firma", "--nip", "1234563218", "--address-line", "ul. \x1b[31mX"],
    ],
)
def test_cli_applies_the_same_text_rules_as_the_api(cli_env, monkeypatch, argv) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(CLI_PASSWORD + "\n"))
    with pytest.raises(SystemExit, match="Invalid input"):
        cli.main(argv)


def test_duplicate_records_give_a_clear_error(cli_env) -> None:
    args = ["create-company", "--name", "Dup", "--nip", "1234563218", "--address-line", "Y"]
    assert cli.main(args) == 0
    with pytest.raises(SystemExit, match="already exists"):
        cli.main(args)


def test_management_commands_create_owner_only_files(cli_env, tmp_path) -> None:
    assert cli.main(["init-db"]) == 0
    assert (tmp_path / "cli.db").stat().st_mode & 0o777 == 0o600


def test_assign_unknown_user_fails(cli_env) -> None:
    with pytest.raises(SystemExit, match="Unknown"):
        cli.main(["assign", "--username", "nobody", "--nip", "1234563218"])


def test_seed_demo_is_refused_without_password(cli_env) -> None:
    with pytest.raises(SystemExit, match="non-production"):
        cli.main(["seed-demo"])


def test_seed_demo_creates_tenants_once(cli_env, monkeypatch, capsys) -> None:
    monkeypatch.setenv("INVOICE_DEMO_PASSWORD", "Demo-Password-For-Tests-1")
    config.get_settings.cache_clear()
    assert cli.main(["seed-demo"]) == 0
    assert cli.main(["seed-demo"]) == 0
    output = capsys.readouterr().out
    assert "Demo data created" in output
    assert "skipped" in output


def test_healthcheck_reports_unhealthy_when_nothing_listens(monkeypatch) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
    monkeypatch.setenv("INVOICE_PORT", str(free_port))
    assert cli.main(["healthcheck"]) == 1
