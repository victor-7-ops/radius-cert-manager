"""Round 19 Topline Connect endpoint: GET /enroll/app/{token} (peek, does
not consume) and POST /enroll/app/{token}/confirm (the actual consume,
called only once ACTION_WIFI_ADD_NETWORKS returns RESULT_OK)."""

import base64
import datetime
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


def _issue_cert(app_settings, client, cn, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    device_id = create_test_device(app_settings, employee_name=cn)
    client.post("/certs/issue", data={"cn": cn, "request_id": str(uuid.uuid4()), "device_id": device_id})
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    cert = session.query(db.Certificate).filter_by(cn=cn).one()
    return cert, session


def _setup(app_settings, throwaway_pki, monkeypatch, cn):
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, f"enroll-app-admin-{cn}")
    app = create_app(app_settings)
    client = TestClient(app, follow_redirects=False)
    login_as(client, app_settings, admin)
    cert, session = _issue_cert(app_settings, client, cn, monkeypatch)
    token = db.create_enrollment_token(session, cert.employee_id, cert.serial)
    anon = TestClient(app, follow_redirects=False)
    return app, anon, cert, session, token


def test_peek_returns_bundle_and_does_not_consume_the_token(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-1")

    resp = anon.get(f"/enroll/app/{token}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["identity"] == cert.cn
    assert isinstance(body["ssids"], list) and body["ssids"]
    assert "password" in body and body["password"]
    assert base64.b64decode(body["p12_base64"])  # decodes without error

    row = db.find_enrollment_token(session, token)
    assert row.consumed_at is None


def test_peek_can_be_retried_after_a_cancelled_sheet(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-2")

    first = anon.get(f"/enroll/app/{token}")
    assert first.status_code == 200
    second = anon.get(f"/enroll/app/{token}")
    assert second.status_code == 200

    row = db.find_enrollment_token(session, token)
    assert row.consumed_at is None


def test_confirm_consumes_the_token(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-3")

    anon.get(f"/enroll/app/{token}")
    confirm = anon.post(f"/enroll/app/{token}/confirm")
    assert confirm.status_code == 204

    row = db.find_enrollment_token(session, token)
    assert row.consumed_at is not None


def test_second_confirm_is_rejected(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-4")

    anon.get(f"/enroll/app/{token}")
    first = anon.post(f"/enroll/app/{token}/confirm")
    assert first.status_code == 204
    second = anon.post(f"/enroll/app/{token}/confirm")
    assert second.status_code == 410


def test_peek_after_confirm_is_rejected(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-5")

    anon.get(f"/enroll/app/{token}")
    anon.post(f"/enroll/app/{token}/confirm")
    resp = anon.get(f"/enroll/app/{token}")
    assert resp.status_code == 410


def test_expired_token_refused_on_peek_and_confirm(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-6")
    row = db.find_enrollment_token(session, token)
    row.expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    session.commit()

    assert anon.get(f"/enroll/app/{token}").status_code == 410
    assert anon.post(f"/enroll/app/{token}/confirm").status_code == 410


def test_revoked_token_refused_on_peek_and_confirm(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-7")
    db.revoke_active_enrollment_tokens_for_employee(session, cert.employee_id)

    assert anon.get(f"/enroll/app/{token}").status_code == 410
    assert anon.post(f"/enroll/app/{token}/confirm").status_code == 410


def test_unknown_token_is_not_found_on_peek_and_confirm(app_settings, throwaway_pki, monkeypatch):
    _write_throwaway_pki(app_settings, throwaway_pki)
    app = create_app(app_settings)
    anon = TestClient(app, follow_redirects=False)
    assert anon.get("/enroll/app/not-a-real-token").status_code == 404
    assert anon.post("/enroll/app/not-a-real-token/confirm").status_code == 404


def test_peek_response_omits_device_identifiers(app_settings, throwaway_pki, monkeypatch):
    app, anon, cert, session, token = _setup(app_settings, throwaway_pki, monkeypatch, "enroll-app-8")

    body = anon.get(f"/enroll/app/{token}").json()
    serialized = str(body).lower()
    assert "serial" not in serialized
    assert "mac" not in serialized
    assert "subsidiary" not in serialized
