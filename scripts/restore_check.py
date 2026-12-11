"""Restore drill (HANDOFF-FLEET.md §8.4, T2): open a backup archive into a
scratch directory, open the DB, verify the cert count, and verify the
restored chain. Exits non-zero on any failure so a timer can run this
unattended and page on failure — "an untested backup is a belief, not a
backup."

T2 finding (26 Nov 2026): the backup this actually drills is
deploy/backup_push.sh's plain `tar czf` of the hub's /data, pushed to the
two CM4s and installed by deploy/backup_forced_command.sh as
~/certmanager-backups/certmanager-<ts>.tar.gz. scripts/backup.py's
encrypted .cmbk format is NOT what runs live. Both archive layouts place
certmanager.db and pki/ at the same paths (backup_push.sh tars /data
whole, which is exactly what build_archive's arcnames target), so this
script auto-detects by magic bytes and skips decryption for a plain
gzip tar -- no passphrase needed against the real live backup.

Usage:
    python -m scripts.restore_check /path/to/certmanager-<ts>.tar.gz
    python -m scripts.restore_check --latest-in ~/certmanager-backups

--latest-in picks the most recently modified *.tar.gz or *.cmbk in that
directory -- what a systemd timer uses, so it doesn't need to know
today's backup's exact filename.

Passphrase (only needed for the legacy .cmbk format) comes from
$BACKUP_PASSPHRASE if set, otherwise prompted.

Round 12 Z1: calls scripts.record_job_run directly too, but this
reliably no-ops here -- deploy/backup-restore-check.service runs this
on each CM4 (topline-freeradius1/2), a different host from the hub
that owns the ScheduledJobRun table, so db.make_engine() can't reach
it. What actually closes the gap: this also drops its result as JSON
at $RESTORE_CHECK_RESULT_PATH (default
/var/lib/certmanager-agent/restore_check_result.json), the same path
deploy/agent/site_agent.py reads on its next check-in and forwards to
the hub authenticated, where app/routes/site.py's checkin handler
records it. Whichever user this service runs as needs write access to
that path -- a one-time host permission fix (see
deploy/agent/site_agent.py's Config for the matching env var).
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.backup import MAGIC, InvalidPassphraseError, NotABackupArchiveError, decrypt_archive, extract_archive


def _fail(message: str) -> int:
    print(f"RESTORE CHECK FAILED: {message}", file=sys.stderr)
    return 1


def _record(success: bool) -> None:
    """Best-effort telemetry, never lets a recording failure change the
    real result -- see module docstring's Round 12 Z1 note on why this
    reliably no-ops on a CM4 today."""
    try:
        from app import config, db

        settings = config.load_settings()
        engine = db.make_engine(str(settings.db_path))
        session = db.make_session_factory(engine)()
        try:
            db.record_job_run(session, "restore_check", success=success)
        finally:
            session.close()
    except Exception as exc:
        print(f"restore_check: FAILED to record telemetry (success={success}): {exc!r}", file=sys.stderr)

    _write_result_for_agent(success)


def _write_result_for_agent(success: bool) -> None:
    """The part that actually reaches the Health page on a CM4 -- see
    module docstring. Best-effort, same safety contract as _record."""
    path = Path(os.environ.get(
        "RESTORE_CHECK_RESULT_PATH", "/var/lib/certmanager-agent/restore_check_result.json"
    ))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "success": success,
            "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }))
    except Exception as exc:
        print(f"restore_check: FAILED to write {path} for site_agent to forward: {exc!r}", file=sys.stderr)


def check_restore(archive_path: Path, passphrase: str, scratch_dir: Path) -> int:
    raw = archive_path.read_bytes()
    if raw.startswith(MAGIC):
        try:
            tar_bytes = decrypt_archive(raw, passphrase)
        except NotABackupArchiveError as e:
            return _fail(str(e))
        except InvalidPassphraseError as e:
            return _fail(str(e))
    else:
        # ponytail: the live backup (backup_push.sh) is a plain gzip tar,
        # not the encrypted .cmbk format -- see module docstring.
        tar_bytes = raw

    extract_archive(tar_bytes, scratch_dir)

    db_path = scratch_dir / "certmanager.db"
    if not db_path.exists():
        return _fail("archive did not contain certmanager.db")

    conn = sqlite3.connect(str(db_path))
    try:
        cert_count = conn.execute("SELECT COUNT(*) FROM certificates").fetchone()[0]
    except sqlite3.OperationalError as e:
        conn.close()
        return _fail(f"restored DB is not openable / missing certificates table: {e}")
    conn.close()

    if cert_count == 0:
        return _fail("restored DB has zero certificates — refusing to call this a success")

    intermediate_crt = scratch_dir / "pki" / "intermediate.crt"
    if not intermediate_crt.exists():
        return _fail("archive did not contain pki/intermediate.crt")

    key_path = scratch_dir / "pki" / "private" / "intermediate.key"
    if key_path.exists():
        try:
            from cryptography.hazmat.primitives import serialization
            from app import pki

            cert = pki.load_cert_pem(intermediate_crt)
            key = pki.load_key_pem(key_path)
            pub_cert = cert.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            pub_key = key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            if pub_cert != pub_key:
                return _fail("restored intermediate key does not match restored intermediate cert")
        except Exception as e:
            return _fail(f"could not read restored cert/key: {e}")

    ca_chain = scratch_dir / "pki" / "ca-chain.pem"
    if ca_chain.exists():
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import ec
            from app import pki

            inter_cert = pki.load_cert_pem(intermediate_crt)
            chain_certs = x509.load_pem_x509_certificates(ca_chain.read_bytes())
            issuer_cert = next((c for c in chain_certs if c.subject == inter_cert.issuer), None)
            if issuer_cert is None:
                return _fail("no certificate in ca-chain.pem matches intermediate.crt issuer")
            if isinstance(issuer_cert.public_key(), ec.EllipticCurvePublicKey):
                issuer_cert.public_key().verify(
                    inter_cert.signature,
                    inter_cert.tbs_certificate_bytes,
                    ec.ECDSA(inter_cert.signature_hash_algorithm),
                )
            else:
                from cryptography.hazmat.primitives.asymmetric import padding
                issuer_cert.public_key().verify(
                    inter_cert.signature,
                    inter_cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    inter_cert.signature_hash_algorithm,
                )
        except Exception as e:
            return _fail(f"verify failed against restored chain: {e}")
    elif not key_path.exists():
        return _fail("no ca-chain.pem and no intermediate.key to verify against")

    print(f"Restore check OK: {cert_count} certificates, chain/key verified.")
    return 0


def find_latest_archive(directory: Path) -> Path | None:
    candidates = sorted(
        list(directory.glob("*.cmbk")) + list(directory.glob("*.tar.gz")),
        key=lambda p: p.stat().st_mtime,
    )
    return candidates[-1] if candidates else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path, nargs="?")
    parser.add_argument(
        "--latest-in", type=Path, metavar="DIR",
        help="check the most recently modified *.tar.gz or *.cmbk in DIR, instead of naming one explicitly",
    )
    args = parser.parse_args()

    if bool(args.archive) == bool(args.latest_in):
        return _fail("pass exactly one of: an archive path, or --latest-in DIR")

    if args.latest_in is not None:
        archive_path = find_latest_archive(args.latest_in)
        if archive_path is None:
            return _fail(f"no *.tar.gz or *.cmbk archives found in {args.latest_in}")
    else:
        archive_path = args.archive
        if not archive_path.exists():
            return _fail(f"no such archive: {archive_path}")

    is_encrypted = archive_path.read_bytes().startswith(MAGIC)
    passphrase = ""
    if is_encrypted:
        passphrase = os.environ.get("BACKUP_PASSPHRASE") or getpass.getpass(
            "Backup encryption passphrase: "
        )

    with tempfile.TemporaryDirectory(prefix="cm-restore-check-") as scratch:
        result = check_restore(archive_path, passphrase, Path(scratch))
    _record(success=(result == 0))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
