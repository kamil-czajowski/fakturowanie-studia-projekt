"""Uniform, non-verbose error responses (fix for Information Disclosure, OWASP A05).

Clients get a generic message plus a ``request_id``; stack traces, SQL errors, file paths
and library messages are written only to the server log under the same request id.
Validation errors are returned without the ``input`` echo (FastAPI's default would
reflect submitted values back - including passwords from a malformed login request).
"""

from __future__ import annotations

import logging
from typing import Any, cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.logging_config import request_id_var
from app.security.middleware import RequestBodyTooLargeError

logger = logging.getLogger("invoice.errors")

MAX_REPORTED_ERRORS = 20


def _body(detail: Any) -> dict[str, Any]:
    return {"detail": detail, "request_id": request_id_var.get()}


async def _http_error(request: Request, exc: Exception) -> JSONResponse:
    http_exc = cast(StarletteHTTPException, exc)
    return JSONResponse(_body(http_exc.detail), status_code=http_exc.status_code, headers=http_exc.headers)


async def _validation_error(request: Request, exc: Exception) -> JSONResponse:
    validation_exc = cast(RequestValidationError, exc)
    all_errors = validation_exc.errors()
    # Bounded response: a body with thousands of unexpected keys must not be amplified into
    # a response with thousands of error objects (CPU, memory and bandwidth DoS).
    errors = [
        {
            "loc": [str(part) for part in error.get("loc", ())],
            "msg": error.get("msg"),
            "type": error.get("type"),
        }
        for error in all_errors[:MAX_REPORTED_ERRORS]
    ]
    body = _body(errors)
    body["error_count"] = len(all_errors)
    return JSONResponse(body, status_code=422)


async def _body_too_large(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(_body("Request body too large"), status_code=413)


async def _unhandled_error(request: Request, exc: Exception) -> JSONResponse:
    logger.error("unhandled_error", exc_info=exc, extra={"path": request.url.path})
    return JSONResponse(_body("Internal server error"), status_code=500)


def install_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(RequestBodyTooLargeError, _body_too_large)
    app.add_exception_handler(Exception, _unhandled_error)
