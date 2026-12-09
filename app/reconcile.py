"""First-run import of pre-existing certs, and issued/-vs-DB reconciliation.

Handoff §5.8: on first run, scan pki/issued/, parse each cert, import CN,
serial, issue date, expiry into SQLite with issued_by="imported".

X2/X3 (Round 10, 2026-12-09): two bugs fixed here, both stemming from the
same root cause -- revocation state lives only in the DB while existence
is proven only by the filesystem, and those two disagreeing is a whole
bug class, not just "don't hard-delete":

- import_existing_certs() used to set status=active unconditionally.
  A hard-deleted (or DB-restored-from-backup) revoked cert whose file
  survived on disk came back active, silently discarding the
  revocation (2026-12-08 incident). It now cross-checks the current CRL
  (option 2 of X2's three proposals) -- revoked on the CRL imports
  revoked; otherwise active. If the CRL isn't readable yet (this can
  run before the CRL machinery is wired at app/main.py's later CRL
  setup), it imports as suspended (CertStatus.suspended -- real
  certificateHold semantics, blocks auth once pushed, see
  app/cert_service.py's regenerate_crl) rather than silently guessing
  active.

- The old call order ran reconcile_issued_dir() AFTER import, so by
  construction every file import had just created a row for was no
  longer "missing a row" -- the orphan count could never be anything
  but zero. app/main.py now calls reconcile_issued_dir() BEFORE import,
  so genuine drift is reported (and surfaced on the Health page via
  app.state.reconciliation_drift) instead of being silently absorbed.
  reconcile_issued_dir() itself is unchanged; only when it's called
  changed.
"""

from __future__ import annotations

from pathlib import Path

from cryptography import x509
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import db, pki


def _serials_on_crl(crl_path: Path | None) -> set[str] | None:
    """Returns the set of serials present on the CRL at crl_path, or None
    if the CRL isn't readable/parseable there -- "can't prove it" must
    never silently mean "it's not revoked"."""
    if crl_path is None or not crl_path.exists():
        return None
    try:
        crl = x509.load_pem_x509_crl(crl_path.read_bytes())
    except Exception:
        return None
    return {str(rc.serial_number) for rc in crl}


def import_existing_certs(
    session: Session, issued_dir: Path, crl_path: Path | None = None
) -> list[str]:
    on_crl = _serials_on_crl(crl_path)
    imported: list[str] = []
    for cert_path in sorted(issued_dir.glob("*.crt")):
        cert = pki.load_cert_pem(cert_path)
        serial = str(cert.serial_number)
        existing = session.scalar(select(db.Certificate).where(db.Certificate.serial == serial))
        if existing is not None:
            continue
        cn, sub_id, role_id = pki.extract_certificate_identity(cert)
        schema_version = 2 if (sub_id and role_id) else 1
        if on_crl is None:
            # Can't prove this serial isn't revoked -- quarantine rather
            # than assume active (X2 option 1, used as the fallback for
            # option 2's main path).
            status = db.CertStatus.suspended
        elif serial in on_crl:
            status = db.CertStatus.revoked
        else:
            status = db.CertStatus.active
        row = db.Certificate(
            cn=cn,
            serial=serial,
            issued_at=cert.not_valid_before_utc,
            expires_at=cert.not_valid_after_utc,
            status=status,
            issued_by="imported",
            request_id=f"imported-{serial}",
            subsidiary_id=sub_id,
            network_role_id=role_id,
            identity_schema_version=schema_version,
        )
        session.add(row)
        imported.append(cn)
    session.commit()
    return imported


def reconcile_issued_dir(session: Session, issued_dir: Path) -> list[str]:
    """Flags any .crt in issued/ with no matching DB row. Must run BEFORE
    import_existing_certs() to mean anything -- see module docstring."""
    orphans: list[str] = []
    if not issued_dir.exists():
        return orphans
    db_serials = set(session.scalars(select(db.Certificate.serial)).all())
    for cert_path in sorted(issued_dir.glob("*.crt")):
        parts = cert_path.stem.split(".")
        if len(parts) > 1 and parts[-1].isdigit() and parts[-1] in db_serials:
            continue
        try:
            cert = pki.load_cert_pem(cert_path)
            serial = str(cert.serial_number)
            if serial not in db_serials:
                orphans.append(cert_path.name)
        except Exception:
            orphans.append(cert_path.name)
    return orphans
