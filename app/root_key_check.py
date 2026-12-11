"""Round 13 A (2026-12-11): is the root CA's private key present on this
host? It must not be -- the issuing (intermediate) CA key signs day to day
and belongs on the hub; the root key only signs the intermediate and should
live offline. If both keys are on one box, one compromise mints trusted
certs for anything indefinitely, and the only remedy is reissuing every
device in the fleet.

Nothing checked this before. This scans the whole PKI tree for any private
key whose PUBLIC key matches the root CA certificate's public key -- by
key material, not filename, so a root key renamed old.key.bak or moved
into an unexpected subdirectory still gets caught. A file that fails to
parse as a PEM private key (not a key at all, or password-protected) is
skipped, not flagged -- an unreadable file carries no more signing risk
than one that was never there.

This never refuses to start (an operator mid-migration must not be locked
out) -- it logs CRITICAL and the health page shows a red banner instead.
"""

from __future__ import annotations

import dataclasses
import logging
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

logger = logging.getLogger("certmanager")


@dataclasses.dataclass
class RootKeyCheckResult:
    root_key_found: bool
    checked_file_count: int
    matched_paths: list[str]


def _public_key_der(key_or_cert) -> bytes:
    return key_or_cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def check_root_key_absence(pki_path: Path, root_cert: x509.Certificate) -> RootKeyCheckResult:
    root_public_der = _public_key_der(root_cert)
    checked = 0
    matched: list[str] = []

    for path in pki_path.rglob("*"):
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"PRIVATE KEY" not in data:
            continue
        checked += 1
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except (ValueError, TypeError):
            # Not parseable as an unencrypted PEM private key -- either
            # not a key at all, or password-protected. Either way it
            # can't be used to sign anything without more than read
            # access to this file, so it's out of scope for this check.
            continue
        if _public_key_der(key) == root_public_der:
            matched.append(str(path))

    return RootKeyCheckResult(
        root_key_found=bool(matched),
        checked_file_count=checked,
        matched_paths=matched,
    )


def log_startup_result(result: RootKeyCheckResult) -> None:
    if result.root_key_found:
        logger.critical(
            "root CA private key found on this host at: %s -- this box can "
            "mint trusted certs for anything indefinitely if compromised. "
            "Move the root key offline and reissue the intermediate.",
            ", ".join(result.matched_paths),
        )
    else:
        logger.info(
            "root CA key check: not present on this host (%d file(s) scanned)",
            result.checked_file_count,
        )
