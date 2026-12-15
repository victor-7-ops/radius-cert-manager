"""One active cert per device, not per employee (Victor, 15 Dec 2026): a
fresh issuance for a device that already has an active cert supersedes it.
Reissue/renewal (cert_service.reissue_certificate) is untouched -- that
path's overlap is deliberate (old cert valid until the new one is
confirmed installed). A deviceless cert has nothing to limit against."""

import uuid

from fastapi.testclient import TestClient

from app import auth, crl_push, db, pki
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


def test_second_cert_for_same_device_revokes_first(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    pushed = []
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: pushed.append(1) or crl_push.PushResult(ok=True, detail="stubbed"))
    admin = _seed_admin(app_settings, "device-limit-admin-1")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="device-limit-target")
    r1 = client.post("/certs/issue", data={"cn": "device-limit-cert-a", "request_id": str(uuid.uuid4()), "device_id": device_id}, follow_redirects=False)
    assert r1.status_code == 303
    r2 = client.post("/certs/issue", data={"cn": "device-limit-cert-b", "request_id": str(uuid.uuid4()), "device_id": device_id}, follow_redirects=False)
    assert r2.status_code == 303

    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    first = session.query(db.Certificate).filter_by(cn="device-limit-cert-a").one()
    second = session.query(db.Certificate).filter_by(cn="device-limit-cert-b").one()
    assert first.status == db.CertStatus.revoked
    assert "superseded" in first.reason
    assert second.status == db.CertStatus.active
    assert pushed  # CRL was pushed because a cert got superseded


def test_different_devices_each_keep_their_own_active_cert(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    admin = _seed_admin(app_settings, "device-limit-admin-2")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_a = create_test_device(app_settings, employee_name="device-a-owner")
    device_b = create_test_device(app_settings, employee_name="device-b-owner")
    client.post("/certs/issue", data={"cn": "device-a-cert", "request_id": str(uuid.uuid4()), "device_id": device_a})
    client.post("/certs/issue", data={"cn": "device-b-cert", "request_id": str(uuid.uuid4()), "device_id": device_b})

    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    a = session.query(db.Certificate).filter_by(cn="device-a-cert").one()
    b = session.query(db.Certificate).filter_by(cn="device-b-cert").one()
    assert a.status == db.CertStatus.active
    assert b.status == db.CertStatus.active


def test_deviceless_cert_is_never_limited(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    admin = _seed_admin(app_settings, "device-limit-admin-3")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    r1 = client.post("/api/certs", json={"cn": "deviceless-a", "request_id": str(uuid.uuid4())})
    r2 = client.post("/api/certs", json={"cn": "deviceless-b", "request_id": str(uuid.uuid4())})
    assert r1.status_code == 201
    assert r2.status_code == 201

    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    a = session.query(db.Certificate).filter_by(cn="deviceless-a").one()
    b = session.query(db.Certificate).filter_by(cn="deviceless-b").one()
    assert a.status == db.CertStatus.active
    assert b.status == db.CertStatus.active


def test_reissue_still_leaves_old_cert_active(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    admin = _seed_admin(app_settings, "device-limit-admin-4")
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    device_id = create_test_device(app_settings, employee_name="reissue-target")
    client.post("/certs/issue", data={"cn": "reissue-cert", "request_id": str(uuid.uuid4()), "device_id": device_id})
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    original = session.query(db.Certificate).filter_by(cn="reissue-cert").one()

    resp = client.post(f"/certs/{original.serial}/reissue", data={"request_id": str(uuid.uuid4())}, follow_redirects=False)
    assert resp.status_code == 303

    session.refresh(original)
    assert original.status == db.CertStatus.active
