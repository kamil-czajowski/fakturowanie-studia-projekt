"""Authentication: Argon2id login, rate limiting, strict JWT validation, revocation."""

from __future__ import annotations

import base64
import json
import time
import uuid

import jwt
import pytest

from tests.conftest import PASSWORD, World


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def _claims(world: World, **overrides: object) -> dict:
    now = int(time.time())
    claims = {
        "sub": world.user_ids["anna"],
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "iss": "invoice-service",
        "aud": "invoice-api",
        "jti": uuid.uuid4().hex,
        "typ": "access",
    }
    claims.update(overrides)
    return {key: value for key, value in claims.items() if value is not None}


def _get_me(world: World, token: str) -> int:
    return world.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code


def test_login_returns_short_lived_token_without_authorization_claims(world: World) -> None:
    response = world.client.post("/api/v1/auth/login", json={"username": "anna", "password": PASSWORD})
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 15 * 60

    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["sub"] == world.user_ids["anna"]
    assert claims["exp"] - claims["iat"] == 15 * 60
    assert {"iss", "aud", "jti", "nbf"} <= claims.keys()
    # Roles/companies are never trusted from the token - they are read from the database.
    assert not {"role", "company_id", "companies"} & claims.keys()
    assert jwt.get_unverified_header(body["access_token"])["alg"] == "HS256"


def test_wrong_password_and_unknown_user_are_indistinguishable(world: World) -> None:
    wrong_password = world.client.post("/api/v1/auth/login", json={"username": "anna", "password": "nope"})
    unknown_user = world.client.post("/api/v1/auth/login", json={"username": "ghost", "password": "nope"})
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json()["detail"] == unknown_user.json()["detail"]


def test_login_is_case_insensitive_for_username(world: World) -> None:
    response = world.client.post("/api/v1/auth/login", json={"username": "ANNA", "password": PASSWORD})
    assert response.status_code == 200


def test_brute_force_is_rate_limited(world: World) -> None:
    for _ in range(world.settings.login_max_attempts):
        response = world.client.post("/api/v1/auth/login", json={"username": "anna", "password": "guess"})
        assert response.status_code == 401
    blocked = world.client.post("/api/v1/auth/login", json={"username": "anna", "password": PASSWORD})
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_password_spraying_from_one_ip_is_rate_limited(make_world) -> None:
    world = make_world(login_max_attempts_per_ip=6)
    statuses = [
        world.client.post(
            "/api/v1/auth/login", json={"username": f"user{i}", "password": "Spring2026!"}
        ).status_code
        for i in range(7)
    ]
    assert statuses[:6] == [401] * 6
    assert statuses[6] == 429


def test_protected_endpoints_require_a_bearer_token(world: World) -> None:
    for path in ("/api/v1/invoices", "/api/v1/companies", "/api/v1/auth/me"):
        response = world.client.get(path)
        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == "Bearer"
    basic = world.client.get("/api/v1/invoices", headers={"Authorization": "Basic YW5uYTphbm5hMTIz"})
    assert basic.status_code == 401


def test_unsigned_alg_none_token_is_rejected(world: World) -> None:
    token = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(_claims(world))}."
    assert _get_me(world, token) == 401


def test_token_forged_with_a_guessed_key_is_rejected(world: World) -> None:
    token = jwt.encode(_claims(world), "secret123-but-padded-to-32-bytes!!", algorithm="HS256")
    assert _get_me(world, token) == 401


@pytest.mark.parametrize(
    "overrides",
    [
        {"exp": int(time.time()) - 60},  # expired
        {"aud": "another-service"},  # wrong audience
        {"iss": "evil-issuer"},  # wrong issuer
        {"jti": None},  # missing mandatory claim
        {"typ": "refresh"},  # wrong token type
        {"sub": str(uuid.uuid4())},  # user does not exist
    ],
)
def test_invalid_claims_are_rejected(world: World, overrides: dict) -> None:
    key = world.settings.jwt_secret.get_secret_value()
    token = jwt.encode(_claims(world, **overrides), key, algorithm="HS256")
    assert _get_me(world, token) == 401


def test_correctly_signed_token_is_accepted(world: World) -> None:
    key = world.settings.jwt_secret.get_secret_value()
    assert _get_me(world, jwt.encode(_claims(world), key, algorithm="HS256")) == 200


def test_oversized_token_is_rejected(world: World) -> None:
    assert _get_me(world, "a" * 5000) == 401


def test_logout_revokes_the_token(world: World) -> None:
    headers = world.auth("anna")
    assert world.client.post("/api/v1/auth/logout", headers=headers).status_code == 204
    assert world.client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_deactivated_user_loses_access_immediately(world: World) -> None:
    headers = world.auth("anna")
    with world.db() as conn:
        conn.execute("UPDATE users SET is_active = 0 WHERE username = 'anna'")
    assert world.client.get("/api/v1/auth/me", headers=headers).status_code == 401
    login = world.client.post("/api/v1/auth/login", json={"username": "anna", "password": PASSWORD})
    assert login.status_code == 401


def test_me_lists_only_assigned_companies(world: World) -> None:
    anna = world.client.get("/api/v1/auth/me", headers=world.auth("anna")).json()
    celina = world.client.get("/api/v1/auth/me", headers=world.auth("celina")).json()
    assert [company["id"] for company in anna["companies"]] == [world.alfa_id]
    assert {company["id"] for company in celina["companies"]} == {world.alfa_id, world.beta_id}
    assert "password_hash" not in json.dumps(anna)


def test_validation_errors_never_echo_the_password(world: World) -> None:
    secret = "Sup3r-Secret-Value-" + "x" * 120
    response = world.client.post("/api/v1/auth/login", json={"username": "anna", "password": secret})
    assert response.status_code == 422
    assert "Sup3r-Secret-Value" not in response.text


def test_login_rejects_unexpected_fields(world: World) -> None:
    response = world.client.post(
        "/api/v1/auth/login", json={"username": "anna", "password": PASSWORD, "role": "admin"}
    )
    assert response.status_code == 422
