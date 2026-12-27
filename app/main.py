"""Application factory: wires configuration, security middleware, routers and services."""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing
from datetime import timedelta

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.config import Settings, get_settings
from app.db import connect, init_db
from app.errors import install_error_handlers
from app.logging_config import configure_logging
from app.routers import auth, companies, health, invoices, ksef
from app.security.middleware import (
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
    UnhandledErrorMiddleware,
)
from app.security.rate_limit import SlidingWindowRateLimiter
from app.security.tokens import TokenService
from app.seed import seed_demo
from app.services.pdf import InvoicePdfRenderer
from app.services.storage import InvoiceStorage

logger = logging.getLogger("invoice.app")

LOGO_UPLOAD_PATH = re.compile(r"/api/v1/companies/[^/]+/logo")

DESCRIPTION = """
Mikroserwis księgowy generujący i przechowujący faktury VAT (PDF).

* uwierzytelnienie: `POST /api/v1/auth/login` -> token Bearer (JWT, 15 min),
* autoryzacja: księgowy widzi wyłącznie firmy, do których jest przypisany,
* dokumentacja API jest dostępna tylko w środowisku `development`.
"""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        init_db(settings.database_path)
        if settings.seed_demo_data and settings.demo_password is not None:
            with closing(connect(settings.database_path)) as conn:
                if seed_demo(
                    conn,
                    password=settings.demo_password.get_secret_value(),
                    storage=app.state.storage,
                    renderer=app.state.renderer,
                    random_nips=settings.ksef_enabled,
                ):
                    logger.info("demo_data_seeded")
        logger.info("startup", extra={"app_env": settings.app_env, "docs": settings.docs_enabled})
        yield

    app = FastAPI(
        title="Invoice Service API",
        version=__version__,
        description=DESCRIPTION,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )

    app.state.settings = settings
    app.state.tokens = TokenService(
        secret=settings.jwt_secret.get_secret_value(),
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        ttl=timedelta(minutes=settings.access_token_ttl_minutes),
    )
    app.state.storage = InvoiceStorage(settings.storage_dir)
    app.state.renderer = InvoicePdfRenderer()
    app.state.login_limiter = SlidingWindowRateLimiter(
        max_events=settings.login_max_attempts, window_seconds=settings.login_window_seconds
    )
    app.state.login_ip_limiter = SlidingWindowRateLimiter(
        max_events=settings.login_max_attempts_per_ip, window_seconds=settings.login_window_seconds
    )
    app.state.write_limiter = SlidingWindowRateLimiter(
        max_events=settings.write_max_per_minute, window_seconds=60
    )
    app.state.logo_limiter = SlidingWindowRateLimiter(
        max_events=settings.logo_uploads_per_minute, window_seconds=60
    )

    install_error_handlers(app)
    for router in (health.router, auth.router, companies.router, invoices.router, ksef.router):
        app.include_router(router)

    # Middleware order: the last one added is the outermost.
    app.add_middleware(UnhandledErrorMiddleware)
    if settings.cors_allowed_origins:
        # Explicit allow-list only; bearer tokens are not cookies, so credentials are off.
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_allowed_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE"],
            allow_headers=["Authorization", "Content-Type"],
            expose_headers=["X-Request-ID", "Content-Disposition", "Location"],
            max_age=600,
        )
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_request_bytes,
        # multipart upload = file (max_logo_bytes) + boundaries and part headers
        overrides=[("PUT", LOGO_UPLOAD_PATH, settings.max_logo_bytes + 64 * 1024)],
    )
    app.add_middleware(
        SecurityHeadersMiddleware, hsts=settings.hsts_enabled, docs_enabled=settings.docs_enabled
    )
    app.add_middleware(RequestContextMiddleware)
    return app
