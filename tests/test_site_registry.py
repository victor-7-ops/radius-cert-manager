"""Site registry + check-in/pull API (HANDOFF-FLEET.md §4). Covers: site
creation and token auth, checkin, CRL pull with ETag/304, server-cert
renewal end to end, cross-site isolation, and that agent routes reject
the admin session cookie."""

import datetime
import json
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app import auth, cert_service, db, pki, site_service
from app.main import create_app
from tests.conftest import login_as


def _csr_pem(cn: str) -> bytes:
    key = pki.generate_private_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def _make_app(tmp_path, monkeypatch, throwaway_pki):
    pki_dir = tmp_path / "pki"
    (pki_dir / "private").mkdir(parents=True)
    (pki_dir / "issued").mkdir(parents=True)
    (pki_dir / "intermediate.crt").write_bytes(pki.cert_to_pem(throwaway_pki["inter_cert"]))
    (pki_dir / "private" / "intermediate.key").write_bytes(
        pki.private_key_to_pem(throwaway_pki["inter_key"])
    )
    env = {
        "SECRET_KEY": "x" * 40, "PKI_PATH": str(pki_dir), "DB_PATH": str(tmp_path / "cm.db"),
        "BIND_HOST": "127.0.0.1", "BIND_PORT": "8443", "RADIUS_HOST": "test-radius-host",
        "RADIUS_SSH_KEY": str(tmp_path / "ssh_key"), "RADIUS_SSH_USER": "crlpush",
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    (tmp_path / "ssh_key").write_text("fake")
    from app.config import load_settings

    app_settings = load_settings()
    app = create_app(app_settings)
    client = TestClient(app, base_url="https://testserver")
    return app, client, app_settings


def _super_admin(app_settings):
    engine = db.make_engine(str(app_settings.db_path))
    session = db.make_session_factory(engine)()
    admin = db.Admin(
        username="alice", password_hash=auth.hash_password("correcthorse123"),
        role=db.AdminRole.super_admin,
    )
    session.add(admin)
    session.commit()
    session.refresh(admin)
    return session, admin


def _create_site_via_api(client, app_settings, name="Boracay", radius_cn="radius-boracay.internal"):
    session, admin = _super_admin(app_settings)
    login_as(client, app_settings, admin)
    resp = client.post("/api/admin/sites", json={"name": name, "radius_cn": radius_cn})
    assert resp.status_code == 200, resp.text
    return resp.json(), session


def test_startup_seeds_one_site_from_radius_host(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    engine = db.make_engine(str(app_settings.db_path))
    session = db.make_session_factory(engine)()
    sites = session.query(db.Site).all()
    assert len(sites) == 1
    assert sites[0].radius_cn == "test-radius-host"


def test_create_site_returns_token_once_and_stores_only_hash(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    assert "token" in body and len(body["token"]) > 20

    site = session.query(db.Site).filter_by(radius_cn="radius-boracay.internal").one()
    assert site.auth_token_hash != body["token"]
    assert body["token"] not in site.auth_token_hash


def test_checkin_rejects_missing_or_bad_token(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    resp = client.post("/api/site/checkin", json={})
    assert resp.status_code == 401

    resp = client.post("/api/site/checkin", json={}, headers={"Authorization": "Bearer garbage"})
    assert resp.status_code == 401


def test_checkin_rejects_admin_session_cookie(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    session, admin = _super_admin(app_settings)
    login_as(client, app_settings, admin)
    # Admin cookie is set, but no Authorization header — agent routes
    # must not accept the cookie as a substitute for a site token.
    resp = client.post("/api/site/checkin", json={})
    assert resp.status_code == 401


def test_checkin_succeeds_with_valid_token_and_updates_last_seen(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    resp = client.post(
        "/api/site/checkin",
        json={"agent_version": "1.0.0", "freeradius_ok": True, "crl_sha256": None},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "next_checkin_interval_seconds" in data

    engine = db.make_engine(str(app_settings.db_path))
    verify_session = db.make_session_factory(engine)()
    site = verify_session.query(db.Site).filter_by(radius_cn="radius-boracay.internal").one()
    assert site.last_seen_at is not None
    assert site.agent_version == "1.0.0"
    assert site.last_reported_freeradius_ok is True


def test_checkin_forwards_restore_check_result_to_job_health(tmp_path, monkeypatch, throwaway_pki):
    """Round 12 Z1 bridge: scripts/restore_check.py can't reach the
    hub's DB directly (different host) -- site_agent.py forwards its
    last result on check-in instead, and this is where it lands."""
    from app import job_health

    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    checked_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    resp = client.post(
        "/api/site/checkin",
        json={
            "agent_version": "1.0.0",
            "freeradius_ok": True,
            "crl_sha256": None,
            "restore_check_result": {"success": True, "checked_at": checked_at},
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text

    engine = db.make_engine(str(app_settings.db_path))
    verify_session = db.make_session_factory(engine)()
    results = {job.name: job for job in job_health.evaluate_job_health(verify_session)}
    assert results["restore_check"].overdue is False
    assert results["restore_check"].last_success is True


def test_checkin_ignores_malformed_restore_check_result(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    resp = client.post(
        "/api/site/checkin",
        json={
            "agent_version": "1.0.0", "freeradius_ok": True, "crl_sha256": None,
            "restore_check_result": {"success": True, "checked_at": "not-a-real-timestamp"},
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text

    engine = db.make_engine(str(app_settings.db_path))
    verify_session = db.make_session_factory(engine)()
    row = verify_session.get(db.ScheduledJobRun, "restore_check")
    assert row is not None  # malformed checked_at falls back to now(), still recorded
    assert row.last_success is True


def test_checkin_forwards_release_info_and_drift_result(tmp_path, monkeypatch, throwaway_pki):
    """Round 15 B1/B3: site_agent.py forwards scripts/release_deploy.py's
    and scripts/check_release_drift.py's last results the same way it
    forwards restore_check_result -- this is where that lands on site."""
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    resp = client.post(
        "/api/site/checkin",
        json={
            "agent_version": "1.0.0", "freeradius_ok": True, "crl_sha256": None,
            "release_info": {
                "tag": "v2026.12.1", "commit": "abc123",
                "deployed_at": "2026-12-14T01:00:00+00:00",
            },
            "release_drift_result": {
                "clean": False, "drifted_files": ["a.service"],
                "checked_at": "2026-12-14T02:00:00+00:00",
            },
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text

    engine = db.make_engine(str(app_settings.db_path))
    verify_session = db.make_session_factory(engine)()
    site = verify_session.get(db.Site, body["id"])
    assert site.release_tag == "v2026.12.1"
    assert site.release_commit == "abc123"
    assert site.release_drift_clean is False
    assert json.loads(site.release_drift_files) == ["a.service"]


def test_checkin_ignores_release_info_without_tag(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    resp = client.post(
        "/api/site/checkin",
        json={
            "agent_version": "1.0.0", "freeradius_ok": True, "crl_sha256": None,
            "release_info": {"commit": "abc123"},
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text

    engine = db.make_engine(str(app_settings.db_path))
    verify_session = db.make_session_factory(engine)()
    site = verify_session.get(db.Site, body["id"])
    assert site.release_tag is None


def test_checkin_flags_renewal_due_when_site_has_no_server_cert_yet(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    resp = client.post(
        "/api/site/checkin",
        json={"agent_version": "1.0.0", "freeradius_ok": True, "crl_sha256": None, "server_cert_serial": None},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["renewal_due"] is True


def test_crl_pull_returns_304_when_etag_matches(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    cert_service.regenerate_crl(
        session, app_settings.pki_path, throwaway_pki["inter_cert"], throwaway_pki["inter_key"],
        validity_days=7,
    )

    resp1 = client.get("/api/site/crl", headers={"Authorization": f"Bearer {token}"})
    assert resp1.status_code == 200
    etag = resp1.headers["etag"]

    resp2 = client.get(
        "/api/site/crl",
        headers={"Authorization": f"Bearer {token}", "If-None-Match": etag},
    )
    assert resp2.status_code == 304


def test_clients_conf_renders_active_aps_and_decrypts_secret(tmp_path, monkeypatch, throwaway_pki):
    from app import ap_secrets

    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    ciphertext = ap_secrets.encrypt_secret("s3cret", app_settings.pki_path)
    session.add(db.AccessPoint(site_id=body["id"], name="ap1", ip_address="10.0.0.1", secret_ciphertext=ciphertext))
    session.add(
        db.AccessPoint(
            site_id=body["id"], name="ap2-inactive", ip_address="10.0.0.2",
            secret_ciphertext=ciphertext, is_active=False,
        )
    )
    session.commit()

    resp = client.get("/api/site/clients-conf", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    assert "client ap1" in resp.text
    assert "secret = s3cret" in resp.text
    assert "ap2-inactive" not in resp.text


def test_clients_conf_returns_304_when_etag_matches(tmp_path, monkeypatch, throwaway_pki):
    from app import ap_secrets

    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    ciphertext = ap_secrets.encrypt_secret("s3cret", app_settings.pki_path)
    session.add(db.AccessPoint(site_id=body["id"], name="ap1", ip_address="10.0.0.1", secret_ciphertext=ciphertext))
    session.commit()

    resp1 = client.get("/api/site/clients-conf", headers={"Authorization": f"Bearer {token}"})
    assert resp1.status_code == 200
    etag = resp1.headers["etag"]

    resp2 = client.get(
        "/api/site/clients-conf",
        headers={"Authorization": f"Bearer {token}", "If-None-Match": etag},
    )
    assert resp2.status_code == 304


def test_clients_conf_does_not_leak_another_sites_aps(tmp_path, monkeypatch, throwaway_pki):
    from app import ap_secrets

    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    session, admin = _super_admin(app_settings)
    login_as(client, app_settings, admin)
    resp_a = client.post("/api/admin/sites", json={"name": "SiteA", "radius_cn": "radius-a.internal"})
    resp_b = client.post("/api/admin/sites", json={"name": "SiteB", "radius_cn": "radius-b.internal"})
    assert resp_a.status_code == 200 and resp_b.status_code == 200
    body_a, body_b = resp_a.json(), resp_b.json()

    ciphertext = ap_secrets.encrypt_secret("other-secret", app_settings.pki_path)
    session.add(db.AccessPoint(site_id=body_b["id"], name="ap-site-b", ip_address="10.0.0.9", secret_ciphertext=ciphertext))
    session.commit()

    resp = client.get("/api/site/clients-conf", headers={"Authorization": f"Bearer {body_a['token']}"})
    assert resp.status_code == 200
    assert resp.text.strip() == ""


def test_server_cert_renewal_end_to_end(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    csr_pem = _csr_pem("radius-boracay.internal")
    resp = client.post(
        "/api/site/server-cert/renew",
        json={"csr_pem": csr_pem.decode(), "request_id": str(uuid.uuid4())},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "BEGIN CERTIFICATE" in data["cert_pem"]
    assert data["serial"]

    engine = db.make_engine(str(app_settings.db_path))
    verify_session = db.make_session_factory(engine)()
    site = verify_session.query(db.Site).filter_by(radius_cn="radius-boracay.internal").one()
    assert site.server_cert_id is not None
    cert = verify_session.get(db.Certificate, site.server_cert_id)
    assert cert.cert_type == "server"


def test_server_cert_renewal_rejects_csr_for_another_sites_cn(tmp_path, monkeypatch, throwaway_pki):
    """A site's token authenticates it as itself; it must not be able to
    submit a CSR bearing a different site's CN and get it signed."""
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    csr_pem = _csr_pem("radius-someone-elses-site.internal")
    resp = client.post(
        "/api/site/server-cert/renew",
        json={"csr_pem": csr_pem.decode(), "request_id": str(uuid.uuid4())},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403


def test_deactivated_site_token_no_longer_authenticates(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]

    site = session.query(db.Site).filter_by(radius_cn="radius-boracay.internal").one()
    site_service.deactivate(session, site, actor="alice")

    resp = client.post("/api/site/checkin", json={}, headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_rotate_token_invalidates_old_token(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    old_token = body["token"]

    resp = client.post(f"/api/admin/sites/{body['id']}/rotate-token")
    assert resp.status_code == 200
    new_token = resp.json()["token"]
    assert new_token != old_token

    old_resp = client.post("/api/site/checkin", json={}, headers={"Authorization": f"Bearer {old_token}"})
    assert old_resp.status_code == 401

    new_resp = client.post("/api/site/checkin", json={}, headers={"Authorization": f"Bearer {new_token}"})
    assert new_resp.status_code == 200


def test_deactivate_and_reactivate_site_via_api(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    site_id = body["id"]
    token = body["token"]

    # Deactivate site via API
    deact_resp = client.post(f"/api/admin/sites/{site_id}/deactivate")
    assert deact_resp.status_code == 200
    assert deact_resp.json()["is_active"] is False

    # Checkin is rejected with 401 when site is deactivated
    resp = client.post("/api/site/checkin", json={}, headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401

    # Reactivate site via API
    react_resp = client.post(f"/api/admin/sites/{site_id}/reactivate")
    assert react_resp.status_code == 200
    assert react_resp.json()["is_active"] is True

    # Checkin succeeds again
    resp2 = client.post("/api/site/checkin", json={}, headers={"Authorization": f"Bearer {token}"})
    assert resp2.status_code == 200


def test_create_site_rejects_duplicate_radius_cn(tmp_path, monkeypatch, throwaway_pki):
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    _create_site_via_api(client, app_settings)
    resp = client.post(
        "/api/admin/sites", json={"name": "Boracay 2", "radius_cn": "radius-boracay.internal"}
    )
    assert resp.status_code == 409


def test_checkin_applies_per_site_renewal_stagger(tmp_path, monkeypatch, throwaway_pki):
    """HANDOFF-FLEET.md §3.3: renewal_due at checkin must be shifted by
    this site's renewal_offset(), not the raw two-thirds-elapsed check —
    otherwise a fleet onboarded on the same day all renews the same night."""
    app, client, app_settings = _make_app(tmp_path, monkeypatch, throwaway_pki)
    body, session = _create_site_via_api(client, app_settings)
    token = body["token"]
    site = session.get(db.Site, body["id"])

    now = datetime.datetime.now(datetime.timezone.utc)
    issued_at = now - datetime.timedelta(days=60)
    expires_at = issued_at + datetime.timedelta(days=90)  # exactly two-thirds elapsed: due with no offset
    cert = db.Certificate(
        cn=site.radius_cn, serial="424242", issued_at=issued_at, expires_at=expires_at,
        issued_by="system", request_id=str(uuid.uuid4()), cert_type="server", site_id=site.id,
    )
    session.add(cert)
    session.commit()

    # Force a known non-zero offset so the assertion doesn't depend on
    # this site's random UUID happening to hash to a 0 offset.
    from app.routes import site as site_route

    monkeypatch.setattr(site_route.cert_service, "renewal_offset", lambda site_id, window: 5)

    resp = client.post(
        "/api/site/checkin",
        json={"agent_version": "1.0.0", "freeradius_ok": True, "server_cert_serial": "424242"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    # At the boundary, a 5-day offset pushes the threshold later — not due yet.
    assert resp.json()["renewal_due"] is False
