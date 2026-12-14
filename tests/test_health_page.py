"""System health page — combines CRL status, cert counts, DB/PKI disk
usage, active sessions, and CA-expiry/orphan warnings into one
ops-focused view. Super Admin only."""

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


def _seed_admin(app_settings, username, role):
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)
    session = db.make_session_factory(engine)()
    admin = db.Admin(username=username, password_hash=auth.hash_password("correcthorse123"), role=role)
    session.add(admin)
    session.commit()
    session.refresh(admin)
    return admin


def test_health_page_requires_super_admin(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    plain_admin = _seed_admin(app_settings, "plain-health-admin", db.AdminRole.admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, plain_admin)

    assert client.get("/health").status_code == 403


def test_health_page_shows_cert_counts_and_storage(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super", db.AdminRole.super_admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    client.post("/certs/issue", data={"cn": "health-device-a", "request_id": str(uuid.uuid4()), "device_id": create_test_device(app_settings)})
    client.post("/certs/issue", data={"cn": "health-device-b", "request_id": str(uuid.uuid4()), "device_id": create_test_device(app_settings)})
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    cert = session.query(db.Certificate).filter_by(cn="health-device-b").one()
    client.post(f"/certs/{cert.serial}/suspend", data={"reason": "test"})

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "System health" in resp.text
    assert "Database file" in resp.text
    assert "PKI directory" in resp.text
    # 2 issued, one now suspended
    assert "Active sessions" in resp.text


def test_health_page_flags_unknown_git_sha(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.delenv("GIT_SHA", raising=False)
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super-sha-unknown", db.AdminRole.super_admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "unknown build" in resp.text


def test_health_page_shows_git_sha_when_set(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("GIT_SHA", "abc1234def5678")
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super-sha-known", db.AdminRole.super_admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "abc1234def56" in resp.text


def test_api_health_returns_git_sha(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setenv("GIT_SHA", "deadbeef0000")
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    admin = _seed_admin(app_settings, "health-api-admin", db.AdminRole.admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, admin)

    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["git_sha"] == "deadbeef0000"


def test_health_page_flags_ca_expiry_and_orphans(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super2", db.AdminRole.super_admin)

    app = create_app(app_settings)  # startup import runs now, against an empty issued/ dir

    # drop a real, validly-signed .crt file into issued/ *after* startup
    # import already ran, with no matching DB row — that's what makes it
    # an orphan for reconcile_issued_dir to flag on the next request.
    key = pki.generate_private_key()
    csr = pki.build_csr(key, "orphan-health-device")
    serial = pki.generate_serial()
    cert = pki.sign_client_cert(csr, throwaway_pki["inter_cert"], throwaway_pki["inter_key"], serial, days=365)
    (app_settings.pki_path / "issued" / "orphan-health-device.crt").write_bytes(pki.cert_to_pem(cert))

    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "Attention needed" in resp.text
    assert "no matching database row" in resp.text


def test_health_page_shows_on_standby_when_no_webhook_configured(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super3", db.AdminRole.super_admin)
    assert app_settings.alert_webhook_url is None

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "On standby" in resp.text
    assert "7 days" in resp.text  # default expiry_alert_days


def test_health_page_load_triggers_expiry_alert_and_posts_slack_json(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super4", db.AdminRole.super_admin)
    app_settings.alert_webhook_url = "https://hooks.example.test/T000/B000/xxx"

    captured = {}

    class _FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["headers"] = dict(req.header_items())
        captured["body"] = req.data
        return _FakeResponse()

    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    client.post("/certs/issue", data={
        "cn": "expiring-soon-device", "request_id": str(uuid.uuid4()), "device_id": create_test_device(app_settings),
    })
    session = db.make_session_factory(db.make_engine(str(app_settings.db_path)))()
    cert = session.query(db.Certificate).filter_by(cn="expiring-soon-device").one()
    import datetime
    cert.expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2)
    session.commit()

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "expiring-soon-device" in resp.text
    assert "Just alerted" in resp.text

    assert captured, "no webhook request was sent"
    assert captured["headers"].get("Content-type") == "application/json"
    import json
    payload = json.loads(captured["body"])
    assert "text" in payload  # Slack incoming-webhook shape
    assert "expiring-soon-device" in payload["text"]

    # reloading the page again must not re-alert on the same cert
    captured.clear()
    resp2 = client.get("/health")
    assert "Just alerted" not in resp2.text
    assert not captured


def test_health_page_shows_fleet_table(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super5", db.AdminRole.super_admin)

    # Seeded site (from RADIUS_HOST) shows up with no check-in yet, i.e. SILENT.
    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "Fleet" in resp.text
    assert "SILENT" in resp.text


def test_api_health_fleet_requires_super_admin(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    plain_admin = _seed_admin(app_settings, "plain-fleet-admin", db.AdminRole.admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, plain_admin)

    resp = client.get("/api/health/fleet")
    assert resp.status_code == 403


def test_api_health_fleet_returns_seeded_site(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-super6", db.AdminRole.super_admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/api/health/fleet")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["status"] == "SILENT"


def test_root_ca_is_test_defaults_true(app_settings):
    """U1: the test-root gate defaults on -- it's an operational fact
    someone flips off the day the real rotation ships, never auto-detected."""
    assert app_settings.root_ca_is_test is True


def test_health_page_timer_audit_missing_shows_warning(app_settings, throwaway_pki, monkeypatch):
    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-timer-missing-super", db.AdminRole.super_admin)

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "Timer install audit has never run" in resp.text


def test_health_page_timer_audit_clean(app_settings, throwaway_pki, monkeypatch):
    import datetime
    import json

    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-timer-clean-super", db.AdminRole.super_admin)

    data_dir = app_settings.pki_path.parent
    (data_dir / "timer_audit.json").write_text(json.dumps({
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "expected_not_installed": [],
        "orphans": [],
        "not_enabled_or_failing": [],
    }))

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "Timer install audit clean" in resp.text


def test_health_page_timer_audit_shows_all_three_drift_categories(app_settings, throwaway_pki, monkeypatch):
    import datetime
    import json

    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-timer-drift-super", db.AdminRole.super_admin)

    data_dir = app_settings.pki_path.parent
    (data_dir / "timer_audit.json").write_text(json.dumps({
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "expected_not_installed": ["certmanager-backup"],
        "orphans": ["certmanager-old-removed-job"],
        "not_enabled_or_failing": ["certmanager-crl"],
    }))

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "Timer unit drift detected" in resp.text
    assert "certmanager-backup" in resp.text
    assert "certmanager-old-removed-job" in resp.text
    assert "certmanager-crl" in resp.text


def test_health_page_timer_audit_stale(app_settings, throwaway_pki, monkeypatch):
    import datetime
    import json

    monkeypatch.setattr(crl_push, "push_crl", lambda *a, **k: crl_push.PushResult(ok=True, detail="stubbed"))
    _write_throwaway_pki(app_settings, throwaway_pki)
    super_admin = _seed_admin(app_settings, "health-timer-stale-super", db.AdminRole.super_admin)

    data_dir = app_settings.pki_path.parent
    old = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)
    (data_dir / "timer_audit.json").write_text(json.dumps({
        "checked_at": old.isoformat(),
        "expected_not_installed": [],
        "orphans": [],
        "not_enabled_or_failing": [],
    }))

    app = create_app(app_settings)
    client = TestClient(app)
    login_as(client, app_settings, super_admin)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert "Timer install audit is stale" in resp.text
