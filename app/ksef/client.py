"""HTTPS client of the KSeF API 2.0 (interactive session).

The destination host comes from a constant table - never from configuration, the database or a
response - redirects are not followed and proxy variables are ignored, so the one component
with Internet access cannot be pointed at another address (SSRF, OWASP A10).
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx2

from app.ksef.crypto import (
    SymmetricKey,
    b64,
    create_test_identity,
    load_rsa_public_key,
    sha256_b64,
    signed_auth_request,
)
from app.ksef.fa3 import FORM_CODE

API_URLS = {"test": "https://api-test.ksef.mf.gov.pl/v2"}
VERIFICATION_URLS = {"test": "https://qr-test.ksef.mf.gov.pl/invoice"}

TIMEOUT_SECONDS = 30.0
LOGIN_POLLS = 20
POLL_INTERVAL_SECONDS = 1.5
MAX_RESPONSE_BYTES = 5 * 1024 * 1024

_REFERENCE_RE = re.compile(r"[A-Za-z0-9-]{10,64}")
_TEMPORARY_HTTP_CODES = frozenset({401, 408, 429})


class KsefError(Exception):
    """A failed KSeF call. ``permanent``: repeating the same request cannot succeed."""

    def __init__(self, message: str, *, permanent: bool = False, retry_after: int = 0) -> None:
        super().__init__(message)
        self.permanent = permanent
        self.retry_after = retry_after


@dataclass(frozen=True)
class InvoiceStatus:
    code: int
    description: str
    ksef_number: str | None
    original_ksef_number: str | None
    original_session_ref: str | None


def _reference(value: Any) -> str:
    """Identifiers returned by KSeF become part of later URLs - accept only the known alphabet."""
    if not isinstance(value, str) or not _REFERENCE_RE.fullmatch(value):
        raise KsefError("unexpected identifier in a KSeF response")
    return value


def _optional_reference(value: Any) -> str | None:
    return None if value is None else _reference(value)


def _describe(status: dict[str, Any]) -> str:
    text = "; ".join([str(status.get("description", "")), *map(str, status.get("details") or [])])
    return f"{status.get('code')}: {text}"[:500]


def _error_message(response: httpx2.Response) -> str:
    """Short description of an API error (problem-details format) without the request echo."""
    try:
        body = response.json()
    except ValueError:
        body = {}
    errors = body.get("errors") if isinstance(body, dict) else None
    parts = [f"HTTP {response.status_code}"]
    if isinstance(body, dict):
        parts.append(str(body.get("detail") or body.get("title") or ""))
    for error in errors or []:
        if isinstance(error, dict):
            parts += [str(error.get("code", "")), str(error.get("description", ""))]
            parts += [str(detail) for detail in error.get("details") or []]
    return " ".join(part for part in parts if part)[:500]


class KsefClient:
    def __init__(
        self,
        environment: str,
        *,
        transport: httpx2.BaseTransport | None = None,
        sleep: Callable[[float], object] = time.sleep,
    ) -> None:
        self.sleep = sleep
        self._http = httpx2.Client(
            base_url=API_URLS[environment],
            timeout=TIMEOUT_SECONDS,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
            headers={"User-Agent": "invoice-service", "X-Error-Format": "problem-details"},
        )

    def close(self) -> None:
        self._http.close()

    def _call(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json: dict[str, Any] | None = None,
        content: bytes | None = None,
    ) -> httpx2.Response:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if content is not None:
            headers["Content-Type"] = "application/xml"
        try:
            response = self._http.request(method, path, json=json, content=content, headers=headers)
        except httpx2.HTTPError as exc:
            raise KsefError(f"KSeF is unreachable ({type(exc).__name__})") from None
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise KsefError("KSeF response too large")
        if response.is_success:
            return response
        code = response.status_code
        retry_after = response.headers.get("Retry-After", "")
        raise KsefError(
            _error_message(response),
            permanent=400 <= code < 500 and code not in _TEMPORARY_HTTP_CODES,
            retry_after=int(retry_after) if retry_after.isdecimal() else 0,
        )

    def _json(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            return self._call(method, path, **kwargs).json()
        except ValueError:
            raise KsefError("KSeF returned a malformed response") from None

    # ----------------------------------------------------------------------- login ---

    @contextmanager
    def login(self, nip: str) -> Iterator[KsefSession]:
        """Authenticate as the company and log out afterwards."""
        token = self._authenticate(nip)
        try:
            yield KsefSession(self, token)
        finally:
            with suppress(KsefError):  # best effort: the token expires on its own within minutes
                self._call("DELETE", "/auth/sessions/current", token=token)

    def _authenticate(self, nip: str) -> str:
        challenge = self._json("POST", "/auth/challenge")["challenge"]
        document = signed_auth_request(challenge, nip, create_test_identity(nip))
        started = self._json("POST", "/auth/xades-signature", content=document)
        reference = _reference(started["referenceNumber"])
        operation_token = str(started["authenticationToken"]["token"])
        for _ in range(LOGIN_POLLS):
            status = self._json("GET", f"/auth/rev2/{reference}", token=operation_token)["status"]
            if status["code"] == 200:
                tokens = self._json("POST", "/auth/token/redeem", token=operation_token)
                return str(tokens["accessToken"]["token"])
            if status["code"] >= 400:
                raise KsefError(f"KSeF login failed - {_describe(status)}")
            self.sleep(POLL_INTERVAL_SECONDS)
        raise KsefError("KSeF login timed out")

    def encryption_key(self) -> tuple[str, str]:
        """(certificate, publicKeyId) currently valid for encrypting session keys."""
        now = datetime.now(UTC)
        usable = [
            entry
            for entry in self._json("GET", "/security/public-key-certificates")
            if "SymmetricKeyEncryption" in entry["usage"]
            and datetime.fromisoformat(entry["validFrom"]) <= now <= datetime.fromisoformat(entry["validTo"])
        ]
        if not usable:
            raise KsefError("KSeF published no valid encryption certificate")
        newest = max(usable, key=lambda entry: datetime.fromisoformat(entry["validFrom"]))
        return str(newest["certificate"]), str(newest["publicKeyId"])


class KsefSession:
    """Operations available after login, all in the context of one company."""

    def __init__(self, client: KsefClient, token: str) -> None:
        self._client = client
        self._token = token

    def open_batch(self) -> InvoiceBatch:
        certificate, key_id = self._client.encryption_key()
        key = SymmetricKey()
        opened = self._client._json(
            "POST",
            "/sessions/online",
            token=self._token,
            json={
                "formCode": FORM_CODE,
                "encryption": {
                    "encryptedSymmetricKey": b64(key.wrapped(load_rsa_public_key(certificate))),
                    "initializationVector": b64(key.iv),
                    "publicKeyId": key_id,
                },
            },
        )
        return InvoiceBatch(self._client, self._token, _reference(opened["referenceNumber"]), key)

    def invoice_status(self, session_ref: str, invoice_ref: str) -> InvoiceStatus:
        path = f"/sessions/{_reference(session_ref)}/invoices/{_reference(invoice_ref)}"
        body = self._client._json("GET", path, token=self._token)
        extensions = body["status"].get("extensions") or {}
        return InvoiceStatus(
            code=int(body["status"]["code"]),
            description=_describe(body["status"]),
            ksef_number=_optional_reference(body.get("ksefNumber")),
            original_ksef_number=_optional_reference(extensions.get("originalKsefNumber")),
            original_session_ref=_optional_reference(extensions.get("originalSessionReferenceNumber")),
        )

    def download_invoice(self, ksef_number: str) -> bytes:
        path = f"/invoices/ksef/{_reference(ksef_number)}"
        return self._client._call("GET", path, token=self._token).content

    def download_upo(self, session_ref: str, ksef_number: str) -> bytes:
        """UPO - the official confirmation of receipt, an XML document sealed by the ministry."""
        path = f"/sessions/{_reference(session_ref)}/invoices/ksef/{_reference(ksef_number)}/upo"
        return self._client._call("GET", path, token=self._token).content


class InvoiceBatch:
    """An open interactive session: invoices encrypted with one symmetric key."""

    def __init__(self, client: KsefClient, token: str, reference: str, key: SymmetricKey) -> None:
        self.reference = reference
        self._client = client
        self._token = token
        self._key = key

    def send(self, document: bytes) -> str:
        encrypted = self._key.encrypt(document)
        accepted = self._client._json(
            "POST",
            f"/sessions/online/{self.reference}/invoices",
            token=self._token,
            json={
                "invoiceHash": sha256_b64(document),
                "invoiceSize": len(document),
                "encryptedInvoiceHash": sha256_b64(encrypted),
                "encryptedInvoiceSize": len(encrypted),
                "encryptedInvoiceContent": b64(encrypted),
                "offlineMode": False,
            },
        )
        return _reference(accepted["referenceNumber"])

    def close(self) -> None:
        self._client._call("POST", f"/sessions/online/{self.reference}/close", token=self._token)
