"""W3 self-service enrollment (Round 16): GET /enroll/{token} — the public,
unauthenticated gate in front of the existing install flow."""

import uuid

from fastapi.testclient import TestClient

from app import auth, crl_push, db, pki
from app.main import create_app
from tests.conftest import create_test_device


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


def _issue_cert(app_settings, client, cn, monkeypatch, crl_push_module):
    monkeypatch.setattr(crl_push_module, "push_crl", lambda *a, **k: crl_push_module.PushResult(ok=True, detail="stubbed"))
    device_id = create_test_device(app_settings, employee_name=cn)
    client.post("/certs/issue", data={"cn": cn, "request_id": str(uuid.uuid4()), "device_id": device_id})
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    cert = session.query(db.Certificate).filter_by(cn=cn).one()
    return cert, session


def test_valid_token_redirects_into_install_flow_and_consumes_once(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "enroll-admin-1")
    app = create_app(app_settings)
    client = TestClient(app, follow_redirects=False)
    from tests.conftest import login_as
    login_as(client, app_settings, admin)

    cert, session = _issue_cert(app_settings, client, "enroll-device-1", monkeypatch, crl_push)
    token = db.create_enrollment_token(session, cert.employee_id, cert.serial)

    anon = TestClient(app, follow_redirects=False)
    resp = anon.get(f"/enroll/{token}")
    assert resp.status_code == 303
    assert resp.headers["location"].startswith(f"/certs/{cert.serial}/install?token=")

    row = db.find_enrollment_token(session, token)
    assert row.consumed_at is not None

    second = anon.get(f"/enroll/{token}")
    assert second.status_code == 410


def test_expired_token_refused(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "enroll-admin-2")
    app = create_app(app_settings)
    client = TestClient(app, follow_redirects=False)
    from tests.conftest import login_as
    login_as(client, app_settings, admin)

    cert, session = _issue_cert(app_settings, client, "enroll-device-2", monkeypatch, crl_push)
    token = db.create_enrollment_token(session, cert.employee_id, cert.serial)
    row = db.find_enrollment_token(session, token)
    import datetime
    row.expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    session.commit()

    anon = TestClient(app, follow_redirects=False)
    resp = anon.get(f"/enroll/{token}")
    assert resp.status_code == 410


def test_revoked_token_refused(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "enroll-admin-3")
    app = create_app(app_settings)
    client = TestClient(app, follow_redirects=False)
    from tests.conftest import login_as
    login_as(client, app_settings, admin)

    cert, session = _issue_cert(app_settings, client, "enroll-device-3", monkeypatch, crl_push)
    token = db.create_enrollment_token(session, cert.employee_id, cert.serial)
    db.revoke_active_enrollment_tokens_for_employee(session, cert.employee_id)

    anon = TestClient(app, follow_redirects=False)
    resp = anon.get(f"/enroll/{token}")
    assert resp.status_code == 410


def test_token_for_revoked_certificate_refused(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "enroll-admin-4")
    app = create_app(app_settings)
    client = TestClient(app, follow_redirects=False)
    from tests.conftest import login_as
    login_as(client, app_settings, admin)

    cert, session = _issue_cert(app_settings, client, "enroll-device-4", monkeypatch, crl_push)
    token = db.create_enrollment_token(session, cert.employee_id, cert.serial)
    cert.status = db.CertStatus.revoked
    session.commit()

    anon = TestClient(app, follow_redirects=False)
    resp = anon.get(f"/enroll/{token}")
    assert resp.status_code == 410


def test_unknown_token_is_not_found(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    anon = TestClient(app, follow_redirects=False)
    resp = anon.get("/enroll/not-a-real-token")
    assert resp.status_code == 404


def test_connect_app_link_redirects_to_enroll(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "enroll-admin-5")
    app = create_app(app_settings)
    client = TestClient(app, follow_redirects=False)
    from tests.conftest import login_as
    login_as(client, app_settings, admin)

    cert, session = _issue_cert(app_settings, client, "enroll-device-5", monkeypatch, crl_push)
    token = db.create_enrollment_token(session, cert.employee_id, cert.serial)

    anon = TestClient(app, follow_redirects=False)
    resp = anon.get(f"/connect/{token}")
    assert resp.status_code == 303
    assert resp.headers["location"] == f"/enroll/{token}"


def test_assetlinks_json_served_unauthenticated(app_settings, throwaway_pki):
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    anon = TestClient(app, follow_redirects=False)
    resp = anon.get("/.well-known/assetlinks.json")
    assert resp.status_code == 200
    body = resp.json()
    assert body[0]["target"]["package_name"] == "com.topline.connect"
    assert "sha256_cert_fingerprints" in body[0]["target"]
