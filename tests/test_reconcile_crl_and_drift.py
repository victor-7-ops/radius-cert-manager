"""X2/X3 (Round 10, 2026-12-09): import_existing_certs() must not import
a revoked cert's file as active, and the file-vs-row drift must be
reported before import absorbs it, not after (when it's always zero by
construction)."""

import datetime

from cryptography import x509
from sqlalchemy import select
from fastapi.testclient import TestClient

from app import db, pki, reconcile
from app.main import create_app


def _make_session(tmp_path):
    engine = db.make_engine(str(tmp_path / "test.db"))
    db.init_db(engine)
    return db.make_session_factory(engine)()


def _issue_cert(tmp_path, throwaway_pki, cn, serial):
    key = pki.generate_private_key()
    csr = pki.build_csr(key, cn)
    cert = pki.sign_client_cert(
        csr, throwaway_pki["inter_cert"], throwaway_pki["inter_key"], serial, days=365
    )
    issued_dir = tmp_path / "issued"
    issued_dir.mkdir(exist_ok=True)
    (issued_dir / f"{cn}.crt").write_bytes(pki.cert_to_pem(cert))
    return issued_dir, cert


def test_import_marks_revoked_serial_as_revoked_when_on_crl(tmp_path, throwaway_pki):
    serial = pki.generate_serial()
    issued_dir, cert = _issue_cert(tmp_path, throwaway_pki, "revoked-device", serial)

    crl = pki.build_crl(
        throwaway_pki["inter_cert"], throwaway_pki["inter_key"],
        [(serial, datetime.datetime.now(datetime.timezone.utc))],
        validity_days=7,
    )
    crl_path = tmp_path / "crl.pem"
    crl_path.write_bytes(pki.crl_to_pem(crl))

    session = _make_session(tmp_path)
    reconcile.import_existing_certs(session, issued_dir, crl_path=crl_path)

    row = session.query(db.Certificate).filter_by(cn="revoked-device").one()
    assert row.status == db.CertStatus.revoked


def test_import_marks_active_when_absent_from_crl(tmp_path, throwaway_pki):
    serial = pki.generate_serial()
    issued_dir, cert = _issue_cert(tmp_path, throwaway_pki, "clean-device", serial)

    # A CRL exists and is readable, but doesn't mention this serial.
    other_serial = pki.generate_serial()
    crl = pki.build_crl(
        throwaway_pki["inter_cert"], throwaway_pki["inter_key"],
        [(other_serial, datetime.datetime.now(datetime.timezone.utc))],
        validity_days=7,
    )
    crl_path = tmp_path / "crl.pem"
    crl_path.write_bytes(pki.crl_to_pem(crl))

    session = _make_session(tmp_path)
    reconcile.import_existing_certs(session, issued_dir, crl_path=crl_path)

    row = session.query(db.Certificate).filter_by(cn="clean-device").one()
    assert row.status == db.CertStatus.active


def test_import_quarantines_when_crl_missing(tmp_path, throwaway_pki):
    serial = pki.generate_serial()
    issued_dir, cert = _issue_cert(tmp_path, throwaway_pki, "no-crl-device", serial)

    session = _make_session(tmp_path)
    # crl_path omitted entirely -- the CRL machinery hasn't been wired
    # yet at this point in startup (app/main.py runs import before the
    # CRL setup later in create_app()).
    reconcile.import_existing_certs(session, issued_dir, crl_path=tmp_path / "does-not-exist.pem")

    row = session.query(db.Certificate).filter_by(cn="no-crl-device").one()
    assert row.status == db.CertStatus.suspended


def test_import_quarantines_when_crl_unparseable(tmp_path, throwaway_pki):
    serial = pki.generate_serial()
    issued_dir, cert = _issue_cert(tmp_path, throwaway_pki, "bad-crl-device", serial)
    crl_path = tmp_path / "crl.pem"
    crl_path.write_bytes(b"not a real CRL")

    session = _make_session(tmp_path)
    reconcile.import_existing_certs(session, issued_dir, crl_path=crl_path)

    row = session.query(db.Certificate).filter_by(cn="bad-crl-device").one()
    assert row.status == db.CertStatus.suspended


def test_drift_computed_before_import_is_never_silently_absorbed(tmp_path, throwaway_pki):
    """Directly exercises the X3 ordering bug: reconcile_issued_dir()
    called AFTER import always reports zero orphans by construction,
    because import just created a row for every one of them. Called
    BEFORE import, the same file reports as drift."""
    serial = pki.generate_serial()
    issued_dir, cert = _issue_cert(tmp_path, throwaway_pki, "drift-device", serial)
    session = _make_session(tmp_path)

    before = reconcile.reconcile_issued_dir(session, issued_dir)
    assert before == ["drift-device.crt"]

    reconcile.import_existing_certs(session, issued_dir, crl_path=tmp_path / "missing.pem")

    after = reconcile.reconcile_issued_dir(session, issued_dir)
    assert after == []


def test_app_boot_reports_drift_on_health_page(app_settings, throwaway_pki):
    """X3 acceptance: put a .crt in issued/ with no row, boot the real
    app, assert the drift is both reported (app.state) and visible on
    the Health page -- fails against the pre-X3 code, where import runs
    before reconciliation and this is always empty."""
    inter_dir = app_settings.pki_path
    (inter_dir / "intermediate.crt").write_bytes(pki.cert_to_pem(throwaway_pki["inter_cert"]))
    (inter_dir / "private" / "intermediate.key").write_bytes(
        pki.private_key_to_pem(throwaway_pki["inter_key"])
    )
    issued_dir = inter_dir / "issued"
    issued_dir.mkdir(parents=True, exist_ok=True)

    key = pki.generate_private_key()
    csr = pki.build_csr(key, "pre-existing-device")
    serial = pki.generate_serial()
    cert = pki.sign_client_cert(csr, throwaway_pki["inter_cert"], throwaway_pki["inter_key"], serial, days=365)
    (issued_dir / "pre-existing-device.crt").write_bytes(pki.cert_to_pem(cert))

    app = create_app(app_settings)

    assert app.state.reconciliation_drift == ["pre-existing-device.crt"]

    client = TestClient(app, base_url="https://testserver")
    from app import auth

    engine = db.make_engine(str(app_settings.db_path))
    session = db.make_session_factory(engine)()
    admin = db.Admin(username="drift-admin", password_hash=auth.hash_password("correcthorse123"), role=db.AdminRole.super_admin)
    session.add(admin)
    session.commit()
    session.refresh(admin)

    from tests.conftest import login_as
    login_as(client, app_settings, admin)

    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert "no matching database row" in resp.text
    assert "pre-existing-device.crt" in resp.text
