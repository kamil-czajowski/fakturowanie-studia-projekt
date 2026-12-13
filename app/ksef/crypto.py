"""Cryptography required by the KSeF API: invoice encryption and the signed login request."""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, OAEP
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml.algorithms import DigestAlgorithm, SignatureMethod
from signxml.xades.xades import XAdESSigner

AUTH_NAMESPACE = "http://ksef.mf.gov.pl/auth/token/2.0"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha256_b64(data: bytes) -> str:
    return b64(hashlib.sha256(data).digest())


@dataclass(frozen=True)
class SymmetricKey:
    """AES-256 key and IV of one KSeF session; a new pair is generated for every session."""

    key: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    iv: bytes = field(default_factory=lambda: secrets.token_bytes(16), repr=False)

    def encrypt(self, data: bytes) -> bytes:
        padder = PKCS7(algorithms.AES.block_size).padder()
        padded = padder.update(data) + padder.finalize()
        # CBC is mandated by the KSeF API. It is not authenticated, so integrity comes from the
        # SHA-256 digests of plaintext and ciphertext sent next to it, and from TLS.
        encryptor = Cipher(algorithms.AES(self.key), modes.CBC(self.iv)).encryptor()  # nosemgrep
        return encryptor.update(padded) + encryptor.finalize()

    def wrapped(self, public_key: rsa.RSAPublicKey) -> bytes:
        """The AES key encrypted for KSeF: RSAES-OAEP with SHA-256 and MGF1-SHA-256."""
        return public_key.encrypt(
            self.key, OAEP(mgf=MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )


def load_rsa_public_key(certificate_b64: str) -> rsa.RSAPublicKey:
    certificate = x509.load_der_x509_certificate(base64.b64decode(certificate_b64, validate=True))
    public_key = certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("KSeF encryption certificate does not contain an RSA key")
    return public_key


@dataclass(frozen=True)
class SigningIdentity:
    key: ec.EllipticCurvePrivateKey = field(repr=False)
    certificate: x509.Certificate


def create_test_identity(nip: str) -> SigningIdentity:
    """Self-signed equivalent of a company seal for the given tax number.

    Accepted by the KSeF *test* environment only, which lets anyone act as any company. The key
    lives in memory for a single login, so there is no credential to store, leak or rotate.
    """
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PL"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Invoice Service KSeF test"),
            x509.NameAttribute(NameOID.ORGANIZATION_IDENTIFIER, f"VATPL-{nip}"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Invoice Service KSeF test"),
        ]
    )
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA384())
    )
    return SigningIdentity(key=key, certificate=certificate)


def signed_auth_request(challenge: str, nip: str, identity: SigningIdentity) -> bytes:
    """``AuthTokenRequest`` with an enveloped XAdES signature."""

    def tag(name: str) -> str:
        return f"{{{AUTH_NAMESPACE}}}{name}"

    root = etree.Element(tag("AuthTokenRequest"), nsmap={None: AUTH_NAMESPACE})
    etree.SubElement(root, tag("Challenge")).text = challenge
    context = etree.SubElement(root, tag("ContextIdentifier"))
    etree.SubElement(context, tag("Nip")).text = nip
    etree.SubElement(root, tag("SubjectIdentifierType")).text = "certificateSubject"

    signer = XAdESSigner(
        signature_algorithm=SignatureMethod.ECDSA_SHA384, digest_algorithm=DigestAlgorithm.SHA256
    )
    certificate = identity.certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    signed = signer.sign(root, key=identity.key, cert=certificate)
    document: bytes = etree.tostring(signed, xml_declaration=True, encoding="UTF-8")
    return document
