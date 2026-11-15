"""Security misconfiguration controls: headers, CORS, API docs exposure, error handling."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import World, make_settings

EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    "cross-origin-resource-policy": "same-origin",
}


@pytest.mark.parametrize(
    ("method", "path", "expected_status"),
    [
        ("GET", "/health", 200),
        ("GET", "/api/v1/invoices", 401),
        ("GET", "/does-not-exist", 404),
        ("POST", "/api/v1/auth/login", 422),
    ],
)
def test_security_headers_on_every_response(
    world: World, method: str, path: str, expected_status: int
) -> None:
    response = world.client.request(method, path, json={})
    assert response.status_code == expected_status
    for header, value in EXPECTED_HEADERS.items():
        assert response.headers[header] == value
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert len(response.headers["x-request-id"]) == 32


def test_request_id_cannot_be_injected_by_the_client(world: World) -> None:
    response = world.client.get("/health", headers={"X-Request-ID": "forged\r\nX-Admin: true"})
    assert response.headers["x-request-id"] != "forged\r\nX-Admin: true"
    assert "x-admin" not in response.headers


def test_hsts_is_sent_in_production_only(world: World, tmp_path) -> None:
    assert "strict-transport-security" not in world.client.get("/health").headers
    with TestClient(create_app(make_settings(tmp_path, app_env="production"))) as client:
        assert client.get("/health").headers["strict-transport-security"].startswith("max-age=63072000")


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"])
def test_api_documentation_is_not_exposed_outside_development(world: World, path: str) -> None:
    assert world.client.get(path).status_code == 404


def test_api_documentation_is_available_in_development(tmp_path) -> None:
    with TestClient(create_app(make_settings(tmp_path, app_env="development"))) as client:
        docs = client.get("/docs")
        assert docs.status_code == 200
        assert "cdn.jsdelivr.net" in docs.headers["content-security-policy"]
        assert client.get("/openapi.json").json()["info"]["title"] == "Invoice Service API"


def test_cors_is_closed_by_default(world: World) -> None:
    response = world.client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in response.headers


def test_cors_allows_only_listed_origins(tmp_path) -> None:
    settings = make_settings(tmp_path, cors_allowed_origins=["https://ksiegowosc.example.com"])
    with TestClient(create_app(settings)) as client:
        allowed = client.get("/health", headers={"Origin": "https://ksiegowosc.example.com"})
        assert allowed.headers["access-control-allow-origin"] == "https://ksiegowosc.example.com"
        assert "access-control-allow-credentials" not in allowed.headers

        denied = client.get("/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in denied.headers

        preflight = client.options(
            "/api/v1/invoices",
            headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
        )
        assert preflight.status_code == 400


def test_unexpected_errors_return_a_generic_message(world: World) -> None:
    @world.client.app.get("/__boom")  # type: ignore[attr-defined]
    def boom() -> None:
        raise RuntimeError("sqlite3.OperationalError near '/srv/app/secret.db'")

    response = world.client.get("/__boom")
    assert response.status_code == 500
    body = response.json()
    assert body["detail"] == "Internal server error"
    assert body["request_id"] == response.headers["x-request-id"]
    assert "sqlite3" not in response.text
    assert "Traceback" not in response.text
    assert response.headers["x-content-type-options"] == "nosniff"


def test_validation_errors_do_not_reflect_input(world: World) -> None:
    marker = "<img src=x onerror=alert('reflected')>"
    response = world.client.get(f"/api/v1/invoices/{marker}", headers=world.auth("anna"))
    assert response.status_code == 422
    assert marker not in response.text
    assert response.headers["content-type"].startswith("application/json")


def test_declared_oversized_body_is_rejected_early(world: World) -> None:
    response = world.client.post(
        "/api/v1/auth/login",
        content=b"{}",
        headers={"Content-Type": "application/json", "Content-Length": str(10 * 1024 * 1024)},
    )
    assert response.status_code == 413


def test_streamed_oversized_body_is_rejected(world: World) -> None:
    def chunks():
        for _ in range(40):
            yield b"x" * (64 * 1024)

    response = world.client.post(
        "/api/v1/auth/login", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413


def test_readiness_probe(world: World) -> None:
    assert world.client.get("/ready").json() == {"status": "ready"}
    assert world.client.get("/health").json() == {"status": "ok"}
