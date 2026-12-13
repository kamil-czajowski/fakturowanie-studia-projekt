"""In-memory KSeF test double (API 2.0) plugged in as an HTTP transport.

It does what the real service does with a request - verifies the XAdES signature, unwraps the
AES key, decrypts the invoice, checks both digests and the XSD - so the tests fail if the
client gets the protocol wrong, not merely if it calls a wrong URL.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, OAEP
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import SignatureConfiguration
from signxml.xades import XAdESVerifier

from app.ksef import fa3
from app.ksef.crypto import AUTH_NAMESPACE

HOST = "api-test.ksef.mf.gov.pl"
CHALLENGE = "20261213-CR-28034A0000-4BEC17A4FB-79"
SESSION = "20261213-SO-2F14610000-242991F8C9-B4"
OLD_SESSION = "20261212-SO-1111111111-2222222222-33"
FA = f"{{{fa3.NAMESPACE}}}"


def _b64_digest(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _encryption_certificate() -> tuple[rsa.RSAPrivateKey, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fake KSeF")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode()


@dataclass
class FakeKsef:
    """Configure behaviour through the public fields, inspect ``documents`` afterwards."""

    polls_before_result: int = 1
    invoice_status: Callable[[str], tuple[int, str]] = lambda number: (200, "Sukces")
    outage: Callable[[httpx2.Request], httpx2.Response | None] = lambda request: None
    documents: dict[str, bytes] = field(default_factory=dict)  # KSeF number -> XML
    requests: list[str] = field(default_factory=list)
    logged_in_nip: str | None = None
    logged_out: int = 0
    closed_sessions: int = 0

    def __post_init__(self) -> None:
        self._rsa, self._certificate = _encryption_certificate()
        self._aes: tuple[bytes, bytes] | None = None
        self._sent: dict[str, dict[str, Any]] = {}

    @property
    def transport(self) -> httpx2.MockTransport:
        return httpx2.MockTransport(self._handle)

    def register(self, ksef_number: str, xml: bytes) -> None:
        """A document that is already in KSeF, e.g. sent just before the worker crashed."""
        self.documents[ksef_number] = xml

    # ------------------------------------------------------------------- protocol ---

    def _handle(self, request: httpx2.Request) -> httpx2.Response:
        assert request.url.scheme == "https"
        assert request.url.host == HOST
        path = request.url.path.removeprefix("/v2")
        self.requests.append(f"{request.method} {path}")
        failure = self.outage(request)
        if failure is not None:
            return failure
        bearer = request.headers.get("Authorization", "").removeprefix("Bearer ")

        if path == "/auth/challenge":
            return httpx2.Response(200, json={"challenge": CHALLENGE})
        if path == "/auth/xades-signature":
            self.logged_in_nip = self._verify_login(request.content)
            body = {"referenceNumber": "20261213-AU-AAAAAAAAAA", "authenticationToken": {"token": "op-token"}}
            return httpx2.Response(202, json=body)
        if path == "/auth/rev2/20261213-AU-AAAAAAAAAA":
            assert bearer == "op-token"
            return httpx2.Response(200, json={"status": {"code": 200, "description": "ok"}})
        if path == "/auth/token/redeem":
            assert bearer == "op-token"
            return httpx2.Response(200, json={"accessToken": {"token": "access"}})
        if path == "/security/public-key-certificates":
            now = datetime.now(UTC)
            entry = {
                "certificate": self._certificate,
                "publicKeyId": "key-1",
                "validFrom": (now - timedelta(days=1)).isoformat(),
                "validTo": (now + timedelta(days=1)).isoformat(),
                "usage": ["SymmetricKeyEncryption"],
            }
            expired = entry | {"publicKeyId": "old", "validTo": (now - timedelta(hours=1)).isoformat()}
            return httpx2.Response(200, json=[expired, entry])

        assert bearer == "access"
        if path == "/auth/sessions/current":
            self.logged_out += 1
            return httpx2.Response(204)
        if path == "/sessions/online":
            return self._open(json.loads(request.content))
        if path == f"/sessions/online/{SESSION}/invoices":
            return self._receive(json.loads(request.content))
        if path == f"/sessions/online/{SESSION}/close":
            self.closed_sessions += 1
            return httpx2.Response(204)
        if path.endswith("/upo"):
            return httpx2.Response(200, content=b"<Potwierdzenie/>")
        if path.startswith("/invoices/ksef/"):
            return httpx2.Response(200, content=self.documents[path.rsplit("/", 1)[-1]])
        if match := re.fullmatch(rf"/sessions/{SESSION}/invoices/(.+)", path):
            return self._status(match[1])
        raise AssertionError(f"unexpected request {request.method} {path}")

    @staticmethod
    def _verify_login(document: bytes) -> str:
        pem_match = re.search(rb"<ds:X509Certificate>([^<]+)</ds:X509Certificate>", document)
        assert pem_match is not None
        certificate = x509.load_der_x509_certificate(base64.b64decode(pem_match[1]))
        verified = XAdESVerifier().verify(
            document,
            x509_cert=certificate,
            expect_references=3,
            expect_config=SignatureConfiguration(require_x509=True),
        )
        signed = verified[0].signed_xml
        assert signed.findtext(f"{{{AUTH_NAMESPACE}}}Challenge") == CHALLENGE
        nip = signed.findtext(f".//{{{AUTH_NAMESPACE}}}Nip")
        identifier = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATION_IDENTIFIER)[0].value
        assert identifier == f"VATPL-{nip}"
        return str(nip)

    def _open(self, body: dict[str, Any]) -> httpx2.Response:
        assert body["formCode"] == {"systemCode": "FA (3)", "schemaVersion": "1-0E", "value": "FA"}
        encryption = body["encryption"]
        assert encryption["publicKeyId"] == "key-1"
        key = self._rsa.decrypt(
            base64.b64decode(encryption["encryptedSymmetricKey"]),
            OAEP(mgf=MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        assert len(key) == 32
        self._aes = (key, base64.b64decode(encryption["initializationVector"]))
        return httpx2.Response(201, json={"referenceNumber": SESSION})

    def _receive(self, body: dict[str, Any]) -> httpx2.Response:
        assert self._aes is not None
        encrypted = base64.b64decode(body["encryptedInvoiceContent"])
        assert body["encryptedInvoiceHash"] == _b64_digest(encrypted)
        assert body["encryptedInvoiceSize"] == len(encrypted)
        decryptor = Cipher(algorithms.AES(self._aes[0]), modes.CBC(self._aes[1])).decryptor()
        unpadder = PKCS7(128).unpadder()
        xml = unpadder.update(decryptor.update(encrypted) + decryptor.finalize()) + unpadder.finalize()
        assert body["invoiceHash"] == _b64_digest(xml)
        assert body["invoiceSize"] == len(xml)
        root = etree.fromstring(xml)
        fa3.validate(root)
        assert root.findtext(f".//{FA}Podmiot1//{FA}NIP") == self.logged_in_nip
        reference = f"20261213-EE-{len(self._sent):010d}"
        self._sent[reference] = {"xml": xml, "number": root.findtext(f".//{FA}P_2"), "polls": 0}
        return httpx2.Response(202, json={"referenceNumber": reference})

    def _status(self, reference: str) -> httpx2.Response:
        sent = self._sent[reference]
        sent["polls"] += 1
        if sent["polls"] <= self.polls_before_result:
            return httpx2.Response(200, json={"status": {"code": 150, "description": "Trwa przetwarzanie"}})
        code, description = self.invoice_status(sent["number"])
        body: dict[str, Any] = {"status": {"code": code, "description": description}}
        if code == 200:
            number = f"{self.logged_in_nip}-20261213-{reference[-10:]}AA-01"
            self.documents[number] = sent["xml"]
            body["ksefNumber"] = number
        if code == 440:
            body["status"]["extensions"] = {
                "originalKsefNumber": next(iter(self.documents)),
                "originalSessionReferenceNumber": OLD_SESSION,
            }
        return httpx2.Response(200, json=body)
