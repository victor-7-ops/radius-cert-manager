"""W3 self-service enrollment (Round 16): POST /employees/enroll-batch —
preview-then-confirm, same shape as the existing bulk import flows."""

import uuid

from fastapi.testclient import TestClient

from app import auth, crl_push, db, mailer, pki
from app.main import create_app
from tests.conftest import create_test_device, login_as


def _write_throwaway_pki(app_settings, throwaway_pki):
    inter_dir = app_settings.pki_path
    (inter_dir / "intermediate.crt").write_bytes(pki.cert_to_pem(throwaway_pki["inter_cert"]))
    (inter_dir / "private" / "intermediate.key").write_bytes(
        pki.private_key_to_pem(throwaway_pki["inter_key"])
    )


def _seed_admin(app_settings, username):
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)
    session = db.make_session_factory(engine)()
    admin = db.Admin(username=username, password_hash=auth.hash_password("correcthorse123"), role=db.AdminRole.admin)
    session.add(admin)
    session.commit()
    session.refresh(admin)
    return admin


def test_batch_skips_employees_with_no_email_or_no_active_cert(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    monkeypatch.setattr(mailer, "send_enrollment_email", lambda settings, to, name, url, expires_at, device_type=None: True)
    admin = _seed_admin(app_settings, "batch-admin-1")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="has-email-and-cert")
    client.post("/certs/issue", data={"cn": "has-email-and-cert", "request_id": str(uuid.uuid4()), "device_id": device_id})

    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    cert = session.query(db.Certificate).filter_by(cn="has-email-and-cert").one()
    with_email = session.get(db.Employee, cert.employee_id)
    with_email.email = "person@topline.ph"

    no_cert_device_id = create_test_device(app_settings, employee_name="has-email-no-cert")
    no_cert_device = session.get(db.Device, no_cert_device_id)
    no_cert_emp = session.get(db.Employee, no_cert_device.employee_id)
    no_cert_emp.email = "other@topline.ph"
    session.commit()

    preview = client.get("/employees/enroll-batch")
    assert preview.status_code == 200
    assert "has-email-and-cert" in preview.text
    assert "has-email-no-cert" not in preview.text

    import re
    batch_token = re.search(r'name="batch_token" value="([^"]+)"', preview.text).group(1)
    confirm = client.post("/employees/enroll-batch", data={"batch_token": batch_token}, follow_redirects=False)
    assert confirm.status_code == 303

    row = session.query(db.EnrollmentToken).filter_by(employee_id=cert.employee_id).one()
    assert row.sent_at is not None
    assert session.query(db.EnrollmentToken).filter_by(employee_id=no_cert_emp.id).count() == 0


def test_resend_issues_new_token_and_invalidates_previous(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    monkeypatch.setattr(mailer, "send_enrollment_email", lambda settings, to, name, url, expires_at, device_type=None: True)
    admin = _seed_admin(app_settings, "resend-admin-1")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="resend-device")
    client.post("/certs/issue", data={"cn": "resend-device", "request_id": str(uuid.uuid4()), "device_id": device_id})
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    cert = session.query(db.Certificate).filter_by(cn="resend-device").one()
    emp = session.get(db.Employee, cert.employee_id)
    emp.email = "resend@topline.ph"
    session.commit()

    first_token = db.create_enrollment_token(session, emp.id, cert.serial)
    first_row = db.find_enrollment_token(session, first_token)

    resp = client.post(f"/people/{emp.id}/enroll-resend", follow_redirects=False)
    assert resp.status_code == 303

    session.refresh(first_row)
    assert first_row.revoked_at is not None

    newest = session.query(db.EnrollmentToken).filter_by(employee_id=emp.id).order_by(db.EnrollmentToken.created_at.desc()).first()
    assert newest.id != first_row.id
    assert newest.revoked_at is None


def test_set_employee_email_directly(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    admin = _seed_admin(app_settings, "set-email-admin")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="set-email-target")
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    device = session.get(db.Device, device_id)
    emp = session.get(db.Employee, device.employee_id)
    assert emp.email is None

    resp = client.post(f"/people/{emp.id}/email", data={"email": "newperson@topline.ph"}, follow_redirects=False)
    assert resp.status_code == 303
    session.refresh(emp)
    assert emp.email == "newperson@topline.ph"


def test_set_employee_email_rejects_malformed(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    admin = _seed_admin(app_settings, "set-email-admin-2")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="bad-email-target")
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    device = session.get(db.Device, device_id)
    emp = session.get(db.Employee, device.employee_id)

    resp = client.post(f"/people/{emp.id}/email", data={"email": "not-an-email"})
    assert resp.status_code == 400
    session.refresh(emp)
    assert emp.email is None
