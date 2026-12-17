"""Certificate operations: keygen, CSR, signing, PKCS12, CRL.

No web or database imports here — this module is tested in isolation
because a subtle bug here produces certificates that look fine and fail
in the field (handoff §11).
"""

from __future__ import annotations

import datetime
import ipaddress
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPrivateKeyTypes,
)
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SERIAL_BITS = 64


class SerialCollisionError(Exception):
    """Raised by caller-supplied uniqueness check; pki.py itself just generates."""


def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def private_key_to_pem(key: CertificateIssuerPrivateKeyTypes) -> bytes:
    # TRAP (handoff §5.1): OpenSSL 3.x wraps "no password" keys in an
    # empty-password encrypted PKCS8 container unless NoEncryption() is
    # passed explicitly. FreeRADIUS's TLS stack rejects that with
    # "bad decrypt". Do not rely on the serialization default.
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def private_key_to_encrypted_pem(key: CertificateIssuerPrivateKeyTypes, password: bytes) -> bytes:
    # Only the offline root CA key uses this (handoff §3 step 1) — every
    # other key in this system (intermediate, client) must be unencrypted
    # PKCS8 per the §5.1 trap above.
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )


def generate_serial() -> int:
    # Random, >=64 bits, never sequential (handoff §5.8): sequential
    # serials leak issuance volume and invite collisions with any
    # parallel tooling. Caller must check DB uniqueness before use.
    return secrets.randbits(SERIAL_BITS) | (1 << (SERIAL_BITS - 1))


def build_csr(
    private_key: CertificateIssuerPrivateKeyTypes, cn: str
) -> x509.CertificateSigningRequest:
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .sign(private_key, hashes.SHA256())
    )


def _cert_builder(
    subject_cn: str,
    issuer_cert: x509.Certificate,
    public_key,
    serial: int,
    days: int,
    subsidiary_id: str | None = None,
    network_role_id: str | None = None,
) -> x509.CertificateBuilder:
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = now - datetime.timedelta(minutes=5)
    not_after = now + datetime.timedelta(days=days)

    # RFC 5280 §4.1.2.5: The certificate's validity period MUST NOT exceed
    # the validity period of the issuing CA certificate.
    ca_not_after = issuer_cert.not_valid_after_utc
    if ca_not_after <= not_before:
        raise ValueError("Issuing CA certificate has already expired")
    if not_after > ca_not_after:
        not_after = ca_not_after

    subject_attrs = [x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]
    if subsidiary_id and network_role_id:
        subject_attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, subsidiary_id))
        subject_attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, network_role_id))

    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name(subject_attrs))
        .issuer_name(issuer_cert.subject)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )


def sign_client_cert(
    csr: x509.CertificateSigningRequest,
    issuer_cert: x509.Certificate,
    issuer_key: CertificateIssuerPrivateKeyTypes,
    serial: int,
    days: int,
    crl_dp_url: str | None = None,
    subsidiary_id: str | None = None,
    network_role_id: str | None = None,
) -> x509.Certificate:
    builder = _cert_builder(
        csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
        issuer_cert,
        csr.public_key(),
        serial,
        days,
        subsidiary_id=subsidiary_id,
        network_role_id=network_role_id,
    )
    builder = (
        builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if crl_dp_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(crl_dp_url)],
                    relative_name=None,
                    crl_issuer=None,
                    reasons=None,
                )
            ]),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def extract_certificate_identity(cert: x509.Certificate) -> tuple[str, str | None, str | None]:
    """Extracts signed (cn, subsidiary_id, network_role_id) from an issued certificate.
    
    Enforces exact cardinality (one O, one OU) if present.
    If multiple O or OU are present, raises ValueError (malformed identity).
    If only one of O or OU is present, raises ValueError (incomplete identity).
    If neither O nor OU is present, returns (cn, None, None) representing legacy Schema 1.
    """
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn_attrs:
        raise ValueError("Certificate is missing Common Name (CN)")
    cn = cn_attrs[0].value

    org_attrs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    ou_attrs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)

    if len(org_attrs) > 1 or len(ou_attrs) > 1:
        raise ValueError("Certificate contains duplicate signed identity attributes")

    if (len(org_attrs) == 1 and len(ou_attrs) == 0) or (len(org_attrs) == 0 and len(ou_attrs) == 1):
        raise ValueError("Certificate contains incomplete signed identity attributes (must have both O and OU or neither)")

    if org_attrs and ou_attrs:
        return cn, org_attrs[0].value, ou_attrs[0].value

    return cn, None, None


@dataclass
class Pkcs12Bundle:
    data: bytes
    password: str
    # Android pre-12 needs the legacy SHA1/3DES PBE profile to import the
    # private key at all; Android 12+ silently drops the private key on
    # that same profile and needs the modern AES one instead (confirmed
    # live, 17 Dec 2026 -- cert installs fine either way, but the wrong
    # profile leaves Wi-Fi's User certificate picker empty with no error).
    # There is no single encoding both accept, so both are built once at
    # issuance and the Android download route picks by parsed OS version.
    legacy_data: bytes | None = None


def _build_pkcs12_data(
    cn: str,
    private_key: CertificateIssuerPrivateKeyTypes,
    cert: x509.Certificate,
    chain: list[x509.Certificate],
    password: str,
    legacy: bool,
) -> bytes:
    if legacy:
        encryption = (
            serialization.PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(50000)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(password.encode())
        )
    else:
        try:
            encryption = serialization.BestAvailableEncryption(password.encode())
        except Exception:
            encryption = (
                serialization.PrivateFormat.PKCS12.encryption_builder()
                .kdf_rounds(50000)
                .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
                .hmac_hash(hashes.SHA1())
                .build(password.encode())
            )
    return pkcs12.serialize_key_and_certificates(
        name=cn.encode(),
        key=private_key,
        cert=cert,
        cas=chain,
        encryption_algorithm=encryption,
    )


def build_pkcs12(
    cn: str,
    private_key: CertificateIssuerPrivateKeyTypes,
    cert: x509.Certificate,
    chain: list[x509.Certificate],
    password: str | None = None,
) -> Pkcs12Bundle:
    if password is None:
        password = secrets.token_urlsafe(18)
    data = _build_pkcs12_data(cn, private_key, cert, chain, password, legacy=False)
    legacy_data = _build_pkcs12_data(cn, private_key, cert, chain, password, legacy=True)
    return Pkcs12Bundle(data=data, password=password, legacy_data=legacy_data)


def load_pkcs12(data: bytes, password: str):
    return pkcs12.load_key_and_certificates(data, password.encode())


def build_crl(
    issuer_cert: x509.Certificate,
    issuer_key: CertificateIssuerPrivateKeyTypes,
    revoked_serials: list[tuple[int, datetime.datetime] | tuple[int, datetime.datetime, x509.ReasonFlags | None]],
    validity_days: int,
) -> x509.CertificateRevocationList:
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=validity_days))
    )
    for entry in revoked_serials:
        serial = entry[0]
        revoked_at = entry[1]
        reason = entry[2] if len(entry) > 2 else None

        revoked_builder = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(revoked_at)
        )
        if reason is not None:
            revoked_builder = revoked_builder.add_extension(
                x509.CRLReason(reason),
                critical=False,
            )
        builder = builder.add_revoked_certificate(revoked_builder.build())
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def sign_server_cert(
    csr: x509.CertificateSigningRequest,
    issuer_cert: x509.Certificate,
    issuer_key: CertificateIssuerPrivateKeyTypes,
    serial: int,
    days: int,
) -> x509.Certificate:
    """Same shape as sign_client_cert but with serverAuth EKU and SubjectAlternativeName —
    used only for the RADIUS server's own cert (handoff §3 step 3), never for
    client certs issued through the app."""
    cn_value = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    builder = _cert_builder(
        cn_value,
        issuer_cert,
        csr.public_key(),
        serial,
        days,
    )

    # Subject Alternative Name (SAN) is required by modern TLS/EAP-TLS
    # supplicants (RFC 5280, Apple iOS 13+, macOS 10.15+, Android 10+).
    san_names: list[x509.GeneralName] = []
    try:
        csr_san = csr.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_names.extend(csr_san.value)
    except x509.ExtensionNotFound:
        pass

    def _is_matching_san(gn: x509.GeneralName, val: str) -> bool:
        if isinstance(gn, x509.DNSName) and gn.value.lower() == val.lower():
            return True
        if isinstance(gn, x509.IPAddress):
            try:
                return gn.value == ipaddress.ip_address(val)
            except ValueError:
                return False
        return False

    if not any(_is_matching_san(gn, cn_value) for gn in san_names):
        try:
            ip_obj = ipaddress.ip_address(cn_value)
            san_names.append(x509.IPAddress(ip_obj))
        except ValueError:
            san_names.append(x509.DNSName(cn_value))

    builder = (
        builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(san_names),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    return builder.sign(issuer_key, hashes.SHA256())


def build_self_signed_ca(cn: str, days: int) -> tuple[x509.Certificate, CertificateIssuerPrivateKeyTypes]:
    key = generate_private_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(generate_serial())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


def build_intermediate_ca(
    cn: str,
    days: int,
    root_cert: x509.Certificate,
    root_key: CertificateIssuerPrivateKeyTypes,
) -> tuple[x509.Certificate, CertificateIssuerPrivateKeyTypes]:
    key = generate_private_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(root_cert.subject)
        .public_key(key.public_key())
        .serial_number(generate_serial())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )
    return cert, key


def load_cert_pem(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def load_key_pem(path: Path, password: bytes | None = None):
    return serialization.load_pem_private_key(path.read_bytes(), password=password)


def cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def crl_to_pem(crl: x509.CertificateRevocationList) -> bytes:
    return crl.public_bytes(serialization.Encoding.PEM)
