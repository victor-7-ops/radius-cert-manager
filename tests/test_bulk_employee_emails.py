"""Bulk employee-email backfill (Round 16 follow-up): updates Employee.email
on existing employees via CSV, same preview-then-confirm shape as the other
bulk flows. Never creates employees."""

from fastapi.testclient import TestClient

from app import auth, db, pki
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


def test_valid_row_updates_email_and_malformed_row_is_reported(app_settings, throwaway_pki):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "email-backfill-admin")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="Backfill Target")
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    device = session.get(db.Device, device_id)
    emp = session.get(db.Employee, device.employee_id)
    emp.employee_number = "EMP-900"
    sub = session.get(db.Subsidiary, emp.subsidiary_id)
    session.commit()

    csv_bytes = (
        f"subsidiary_code,employee_number,email\r\n"
        f"{sub.code},EMP-900,backfilled@topline.ph\r\n"
        f"{sub.code},EMP-DOES-NOT-EXIST,nobody@topline.ph\r\n"
    ).encode()

    preview = client.post(
        "/bulk/employee-emails/preview",
        files={"csv_file": ("emails.csv", csv_bytes, "text/csv")},
    )
    assert preview.status_code == 200
    assert "Backfill Target" in preview.text
    assert "no employee with number" in preview.text

    import re
    batch_token = re.search(r'name="batch_token" value="([^"]+)"', preview.text).group(1)
    confirm = client.post("/bulk/employee-emails/confirm", data={"batch_token": batch_token})
    assert confirm.status_code == 200

    session.refresh(emp)
    assert emp.email == "backfilled@topline.ph"


def test_malformed_email_is_rejected_at_preview(app_settings, throwaway_pki):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "email-backfill-admin-2")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="Bad Email Target")
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    device = session.get(db.Device, device_id)
    emp = session.get(db.Employee, device.employee_id)
    emp.employee_number = "EMP-901"
    sub = session.get(db.Subsidiary, emp.subsidiary_id)
    session.commit()

    csv_bytes = f"subsidiary_code,employee_number,email\r\n{sub.code},EMP-901,not-an-email\r\n".encode()
    preview = client.post(
        "/bulk/employee-emails/preview",
        files={"csv_file": ("emails.csv", csv_bytes, "text/csv")},
    )
    assert preview.status_code == 200
    assert "doesn&#39;t look like an email" in preview.text or "doesn't look like an email" in preview.text

    session.refresh(emp)
    assert emp.email is None
