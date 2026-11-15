"""Application configuration (12-factor): environment variables and mounted secret files.

Every option uses the ``INVOICE_`` prefix, e.g. ``INVOICE_JWT_SECRET``. Secrets can also be
provided as files in ``/run/secrets`` (Docker/Kubernetes secrets), e.g.
``/run/secrets/invoice_jwt_secret`` - this keeps them out of ``docker inspect`` and process
environment dumps.

Defaults are secure: production mode, API docs disabled, no CORS, no demo data. The service
refuses to start with a weak signing key (fail fast instead of running insecurely).
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

SECRETS_DIR = Path(os.environ.get("INVOICE_SECRETS_DIR", "/run/secrets"))

MIN_PASSWORD_LENGTH = 15  # NIST SP 800-63B-4, single-factor passwords

_KNOWN_WEAK_SECRETS = frozenset(
    {
        "secret",
        "secret123",
        "changeme",
        "change-me",
        "change_me",
        "password",
        "jwt-secret",
        "jwt_secret",
        "supersecret",
        "your-secret-key",
    }
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="INVOICE_", extra="ignore", frozen=True)

    # development: Swagger UI + demo data | staging/test: production-like + demo data allowed
    app_env: Literal["development", "test", "staging", "production"] = "production"

    # --- authentication -------------------------------------------------------------------
    jwt_secret: SecretStr = Field(min_length=32)
    jwt_issuer: str = "invoice-service"
    jwt_audience: str = "invoice-api"
    access_token_ttl_minutes: int = Field(default=15, ge=1, le=60)

    # --- storage --------------------------------------------------------------------------
    database_path: Path = Path("/data/invoices.db")
    storage_dir: Path = Path("/data/invoices")

    # --- HTTP -----------------------------------------------------------------------------
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    forwarded_allow_ips: str = "127.0.0.1"
    cors_allowed_origins: list[str] = Field(default_factory=list)
    # JSON bodies: the largest valid invoice (50 items) is ~40 KiB; logo uploads have their own limit.
    max_request_bytes: int = Field(default=64 * 1024, ge=1024)

    # --- abuse protection -----------------------------------------------------------------
    login_max_attempts: int = Field(default=5, ge=1)
    login_max_attempts_per_ip: int = Field(default=20, ge=1)
    login_window_seconds: int = Field(default=60, ge=1)
    write_max_per_minute: int = Field(default=30, ge=1)
    logo_uploads_per_minute: int = Field(default=5, ge=1)
    max_logo_bytes: int = Field(default=512 * 1024, ge=1024)

    # --- demo / observability -------------------------------------------------------------
    seed_demo_data: bool = False
    demo_password: SecretStr | None = None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    @property
    def docs_enabled(self) -> bool:
        """Swagger UI / OpenAPI schema are exposed only in development."""
        return self.app_env == "development"

    @property
    def hsts_enabled(self) -> bool:
        return self.app_env == "production"

    @field_validator("jwt_secret")
    @classmethod
    def _reject_weak_secret(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        if raw.strip().lower() in _KNOWN_WEAK_SECRETS or len(set(raw)) < 12:
            raise ValueError("jwt_secret is too weak - generate one with `make secrets`")
        return value

    @field_validator("cors_allowed_origins")
    @classmethod
    def _reject_wildcard_origin(cls, origins: list[str]) -> list[str]:
        if any(origin.strip() == "*" for origin in origins):
            raise ValueError("wildcard CORS origin is not allowed - list trusted origins explicitly")
        return origins

    @model_validator(mode="after")
    def _check_demo_seeding(self) -> Settings:
        if self.seed_demo_data:
            if self.app_env == "production":
                raise ValueError("demo data seeding is forbidden in production")
            password = self.demo_password.get_secret_value() if self.demo_password else ""
            if len(password) < MIN_PASSWORD_LENGTH:
                raise ValueError(
                    f"INVOICE_DEMO_PASSWORD (min. {MIN_PASSWORD_LENGTH} chars) is required for seeding"
                )
        return self


@lru_cache
def get_settings() -> Settings:
    """Load settings once per process; secret files are read only if the directory exists."""
    secrets_dir = SECRETS_DIR if SECRETS_DIR.is_dir() else None
    return Settings(_secrets_dir=secrets_dir)
