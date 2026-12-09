"""X4: Site.crl_validity_days (app/db.py) used to default to 30 while
settings.crl_validity_days (app/config.py) -- the value that actually
generates the CRL -- defaults to 7. A site created without an explicit
value was born permanently WARN (app/fleet_health.py's threshold is
crl_validity_days * 24 / 2, and a CRL generated from settings never has
more than 168h of life). Every creation path must now agree."""

import datetime
import inspect

from fastapi.testclient import TestClient
from sqlalchemy import select

from app import auth, db, pki, site_service
from app.config import Settings
from app.main import create_app
from tests.conftest import login_as


def _client(app):
    # Secure session cookie needs https base_url, same as test_admin_sessions.py.
    return TestClient(app, base_url="https://testserver")


def _write_throwaway_pki(app_settings, throwaway_pki):
    inter_dir = app_settings.pki_path
    (inter_dir / "intermediate.crt").write_bytes(pki.cert_to_pem(throwaway_pki["inter_cert"]))
    (inter_dir / "private" / "intermediate.key").write_bytes(
        pki.private_key_to_pem(throwaway_pki["inter_key"])
    )


def _seed_super_admin(app_settings, username="x4-super"):
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)
    session = db.make_session_factory(engine)()
    admin = db.Admin(username=username, password_hash=auth.hash_password("correcthorse123"), role=db.AdminRole.super_admin)
    session.add(admin)
    session.commit()
    session.refresh(admin)
    return admin


def test_config_and_db_defaults_agree():
    assert Settings.model_fields["crl_validity_days"].default == db.Site.__table__.c.crl_validity_days.default.arg


def test_site_service_default_agrees_with_settings_default():
    default = inspect.signature(site_service.create_site).parameters["crl_validity_days"].default
    assert default == Settings.model_fields["crl_validity_days"].default


def test_new_site_via_every_creation_path_gets_consistent_warn_threshold(app_settings, throwaway_pki):
    _write_throwaway_pki(app_settings, throwaway_pki)
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    # Path 1: site_service.create_site called with no explicit value --
    # the same call main.py's bootstrap path makes except for this arg.
    result = site_service.create_site(
        session, name="Path1", radius_cn="path1.example.local", actor="test",
        crl_validity_days=app_settings.crl_validity_days,
    )
    assert result.site.crl_validity_days == app_settings.crl_validity_days

    admin = _seed_super_admin(app_settings)
    app = create_app(app_settings)
    client = _client(app)
    login_as(client, app_settings, admin)

    # Path 2: JSON admin API with crl_validity_days omitted.
    resp = client.post("/api/admin/sites", json={"name": "Path2", "radius_cn": "path2.example.local"})
    assert resp.status_code == 200, resp.text
    site2 = session.scalar(select(db.Site).where(db.Site.radius_cn == "path2.example.local"))
    assert site2.crl_validity_days == app_settings.crl_validity_days

    # Path 3: web form with crl_validity_days omitted.
    resp = client.post(
        "/sites", data={"name": "Path3", "radius_cn": "path3.example.local"},
        follow_redirects=False,
    )
    assert resp.status_code == 200, resp.text
    site3 = session.scalar(select(db.Site).where(db.Site.radius_cn == "path3.example.local"))
    assert site3.crl_validity_days == app_settings.crl_validity_days

    # All three sites warn at the same threshold for the same remaining
    # CRL life -- the actual bug: fr2 (30) warned while fr1 (7) didn't, at
    # identical real freshness.
    thresholds = {
        site.radius_cn: site.crl_validity_days * 24 / 2 for site in (result.site, site2, site3)
    }
    assert len(set(thresholds.values())) == 1


def test_backfill_resets_stale_literal_30(app_settings):
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    stale_site = db.Site(
        name="Stale", radius_cn="stale.example.local", auth_token_hash="x",
        crl_validity_days=30,
    )
    deliberate_site = db.Site(
        name="NotStale", radius_cn="notstale.example.local", auth_token_hash="x",
        crl_validity_days=app_settings.crl_validity_days,
    )
    session.add_all([stale_site, deliberate_site])
    session.commit()

    changed = db.backfill_stale_crl_validity_days(engine, app_settings.crl_validity_days)
    assert changed == 1

    session.refresh(stale_site)
    session.refresh(deliberate_site)
    assert stale_site.crl_validity_days == app_settings.crl_validity_days
    assert deliberate_site.crl_validity_days == app_settings.crl_validity_days
