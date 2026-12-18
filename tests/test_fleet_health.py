"""Fleet status derivation (HANDOFF-FLEET.md §5) and the edge-triggered
alert dedup in app/fleet_watch.py (§5.1 TRAP: exactly one alert per
transition, not one per scheduler run)."""

import datetime
import uuid
from pathlib import Path

import sqlalchemy

from app import crl_health, db, fleet_health, fleet_watch


def _fresh(site_id="s", hours_remaining=1000.0, is_current=True, is_critical=False):
    return crl_health.HostCrlFreshness(
        site_id=site_id, name="Boracay", radius_cn="radius-boracay.internal",
        reported_sha256="abc", is_current=is_current,
        hours_remaining=hours_remaining, is_critical=is_critical,
    )


def _site(**overrides):
    defaults = dict(
        id=str(uuid.uuid4()), name="Boracay", radius_cn="radius-boracay.internal",
        subsidiary="Lezzgo Boracay", auth_token_hash="x", crl_validity_days=30,
        checkin_interval_seconds=3600, is_active=True,
    )
    defaults.update(overrides)
    return db.Site(**defaults)


def _seed_fresh_crl(session, site) -> None:
    """Round 20 fleet_watch tests go through the DB-backed
    evaluate_fleet()/per_host_crl_freshness(), which fail-closed to
    is_critical=True for any site with no reported CRL hash. Seed a
    current, far-from-expiry CRL so these tests exercise the
    freeradius_ok/canary_ok signal in isolation rather than always
    starting at CRITICAL."""
    now = datetime.datetime.now(datetime.timezone.utc)
    # Comfortably more than half of _site's default crl_validity_days (30)
    # -- the WARN branch fires at <= half the validity window remaining.
    crl_health.record_generation(session, next_update=now + datetime.timedelta(days=60), sha256="deadbeef")
    crl_health.record_push_result(session, True)
    site.last_reported_crl_sha256 = "deadbeef"


def _cert(days_remaining, **overrides):
    now = datetime.datetime.now(datetime.timezone.utc)
    defaults = dict(
        id=str(uuid.uuid4()), cn="radius-boracay.internal", serial="1",
        issued_at=now - datetime.timedelta(days=1),
        expires_at=now + datetime.timedelta(days=days_remaining),
        status=db.CertStatus.active, issued_by="alice", request_id=str(uuid.uuid4()),
        cert_type="server",
    )
    defaults.update(overrides)
    return db.Certificate(**defaults)


def test_ok_when_everything_fresh():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now - datetime.timedelta(minutes=5))
    cert = _cert(days_remaining=300)
    health = fleet_health.evaluate_site(site, cert, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.ok


def test_silent_when_missed_more_than_three_intervals():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(
        last_seen_at=now - datetime.timedelta(hours=4),  # 4 intervals at 1h each
        checkin_interval_seconds=3600,
    )
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.silent


def test_silent_when_never_checked_in():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=None)
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.silent


def test_critical_when_freeradius_down():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, last_reported_freeradius_ok=False)
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.critical


def test_critical_when_cert_expiring_within_14_days():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now)
    cert = _cert(days_remaining=10)
    health = fleet_health.evaluate_site(site, cert, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.critical


def test_critical_when_crl_expiring_within_48_hours():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, crl_validity_days=30)
    health = fleet_health.evaluate_site(
        site, None, _fresh(hours_remaining=23.0, is_critical=True), now=now,
    )
    assert health.status == fleet_health.SiteStatus.critical


def test_critical_when_site_not_running_latest_crl():
    """Task N item 2: a site running a stale CRL must show critical on
    its own, even though the hub's own current CRL is perfectly fresh —
    this is exactly the "averaged into a fleet-wide green banner" gap."""
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now)
    stale = crl_health.HostCrlFreshness(
        site_id=site.id, name=site.name, radius_cn=site.radius_cn,
        reported_sha256="old-hash", is_current=False,
        hours_remaining=None, is_critical=True,
    )
    health = fleet_health.evaluate_site(site, None, stale, now=now)
    assert health.status == fleet_health.SiteStatus.critical
    assert health.crl_is_current is False


def test_critical_when_canary_probe_fails():
    """Task O2: the core gap this closes -- a site can have a fresh CRL,
    a healthy service, and an OK check-in, and still reject every real
    authentication. That must not read as OK."""
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, last_canary_ok=False)
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.critical
    assert health.canary_ok is False


def test_ok_when_canary_never_probed():
    """A site with no canary configured yet (task O2 setup is opt-in per
    site) must not show critical just because nobody's issued it a
    canary cert -- that's "not configured", not "failing"."""
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, last_canary_ok=None)
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.ok
    assert health.canary_ok is None


def test_warn_when_cert_inside_renewal_window_but_not_critical():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now)
    # 90-day cert, 25 days remaining: under the 1/3-remaining renewal_due
    # threshold (30 days), but comfortably clear of the 14-day CRITICAL cutoff.
    cert = _cert(
        days_remaining=25,
        issued_at=now - datetime.timedelta(days=65),
    )
    health = fleet_health.evaluate_site(site, cert, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.warn


def test_warn_when_agent_version_behind_hub():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, agent_version="0.9.0")
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.warn
    assert health.agent_behind is True


def test_ok_when_agent_version_matches_hub():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, agent_version=fleet_health.CURRENT_AGENT_VERSION)
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.ok
    assert health.agent_behind is False


def test_agent_behind_none_when_never_reported():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, agent_version=None)
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.ok
    assert health.agent_behind is False


def test_warn_on_one_missed_checkin():
    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(
        last_seen_at=now - datetime.timedelta(hours=1, minutes=30),
        checkin_interval_seconds=3600,
    )
    health = fleet_health.evaluate_site(site, None, _fresh(), now=now)
    assert health.status == fleet_health.SiteStatus.warn


def test_fleet_watch_fires_once_on_transition_then_stays_quiet(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=None)  # SILENT from the start
    session.add(site)
    session.commit()

    alerts = []
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1

    # Second run, nothing changed — must NOT alert again.
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1


def test_fleet_watch_alerts_again_on_recovery(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=None)
    session.add(site)
    session.commit()

    alerts = []
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1

    site.last_seen_at = now
    site.last_reported_freeradius_ok = True
    session.commit()

    # Round 20 hysteresis: a single good read after a bad one must NOT
    # yet announce recovery.
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1

    # A second consecutive good read confirms it.
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 2  # recovery to OK is its own transition


def test_critical_when_orphaned_role_binding_exists(tmp_path):
    engine = db.make_engine(str(tmp_path / "test.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    sub = db.Subsidiary(code="sub1", display_name="Sub 1", is_active=True)
    session.add(sub)
    session.flush()
    role = db.NetworkRole(subsidiary_id=sub.id, code="r1", display_name="R1", is_active=True)
    session.add(role)
    session.flush()

    site = _site(crl_validity_days=7)
    session.add(site)
    session.add(db.SiteSubsidiary(site_id=site.id, subsidiary_id=sub.id, is_active=True))
    session.add(
        db.SiteRoleBinding(
            site_id=site.id,
            subsidiary_id=sub.id,
            network_role_id=role.id,
            vlan_id=100,
            platform_enabled=True,
            tenant_enabled=True,
            config_revision=1,
        )
    )
    session.commit()

    # Reproduce the real incident: the role row deleted out from under a
    # binding that still references it, not a binding inserted against a
    # role that never existed. FK enforcement off for the delete only.
    session.execute(sqlalchemy.text("PRAGMA foreign_keys=OFF"))
    session.execute(sqlalchemy.text("DELETE FROM network_roles WHERE id = :rid"), {"rid": role.id})
    session.commit()
    session.expire_all()

    now = datetime.datetime.now(datetime.timezone.utc)
    site.last_seen_at = now

    health = fleet_health.evaluate_site(site, None, _fresh(), now=now, session=session)

    assert health.orphaned_role_bindings == 1
    assert health.status == fleet_health.SiteStatus.critical


def test_ok_when_no_orphaned_bindings_and_otherwise_healthy(tmp_path):
    engine = db.make_engine(str(tmp_path / "test2.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(crl_validity_days=7)
    site.last_seen_at = now
    session.add(site)
    session.commit()

    health = fleet_health.evaluate_site(site, None, _fresh(), now=now, session=session)

    assert health.orphaned_role_bindings == 0
    assert health.cross_tenant_mismatch_bindings == 0


# --- Round 20: bug fixes (agent version source, duplicate alerter, hysteresis) ---


def test_agent_version_unaffected_by_file_outside_bundle(tmp_path):
    """The bug this closes: CURRENT_AGENT_VERSION used to be the hub's
    GIT_SHA, so a commit touching app/static/some-binary.apk (nothing a
    site agent ever pulls) marked every site agent_behind. Now it's the
    sha256 of the bundle's own content (app/agent_bundle.py) -- a file
    OUTSIDE AGENT_BUNDLE_FILES changing in the same source tree must not
    move it."""
    from app import agent_bundle

    src = tmp_path / "src"
    (src / "deploy" / "agent").mkdir(parents=True)
    (src / "app" / "static").mkdir(parents=True)
    (src / "deploy" / "agent" / "site_agent.py").write_text("# v1\n")
    (src / "app" / "db.py").write_text("# db v1\n")
    (src / "app" / "site_policy.py").write_text("# policy v1\n")
    (src / "app" / "static" / "topline-connect.apk").write_bytes(b"old apk bytes")

    before = agent_bundle.compute_version(src)

    # Simulate "a commit changed something outside the bundle": a file
    # nothing in AGENT_BUNDLE_FILES references changes, nothing in the
    # bundle itself does.
    (src / "app" / "static" / "topline-connect.apk").write_bytes(b"brand new apk bytes, totally different")

    after = agent_bundle.compute_version(src)
    assert after == before


def test_agent_version_changes_when_bundle_file_changes(tmp_path):
    """The other half: it DOES need to move when a file the agent actually
    pulls changes, or staleness detection goes blind."""
    from app import agent_bundle

    src = tmp_path / "src"
    (src / "deploy" / "agent").mkdir(parents=True)
    (src / "app").mkdir()
    (src / "deploy" / "agent" / "site_agent.py").write_text("# v1\n")
    (src / "app" / "db.py").write_text("# db v1\n")
    (src / "app" / "site_policy.py").write_text("# policy v1\n")

    v1 = agent_bundle.compute_version(src)

    (src / "deploy" / "agent" / "site_agent.py").write_text("# v2 -- actually changed\n")
    v2 = agent_bundle.compute_version(src)

    assert v1 != v2


def test_run_fleet_watch_has_exactly_one_caller():
    """The other Round 20 bug: canary_probe.py used to ALSO call
    app.state.run_fleet_watch() at the end of its own run, so two
    independently-timed processes (this script and fleet_watch.timer)
    both alerted on the same transition -- duplicate Slack posts, and
    occasional reads of canary results mid-write. fleet_watch.timer keeps
    sole ownership (it evaluates every active site; canary_probe.py only
    iterates sites with canary_cert_id set, so moving ownership the other
    way would have silently narrowed fleet coverage)."""
    repo_root = Path(__file__).resolve().parent.parent
    canary_probe_lines = (repo_root / "scripts" / "canary_probe.py").read_text().splitlines()
    fleet_watch_script_src = (repo_root / "scripts" / "fleet_watch.py").read_text()

    live_calls = [
        line for line in canary_probe_lines
        if "run_fleet_watch()" in line and not line.strip().startswith("#")
    ]
    assert live_calls == [], f"canary_probe.py still calls run_fleet_watch(): {live_calls}"
    assert "app.state.run_fleet_watch()" in fleet_watch_script_src


def test_fleet_watch_hysteresis_degrades_immediately(tmp_path):
    engine = db.make_engine(str(tmp_path / "r20_1.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, last_reported_freeradius_ok=True)
    session.add(site)
    _seed_fresh_crl(session, site)
    session.commit()

    alerts = []
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 0  # starts OK, nothing to announce

    site.last_reported_freeradius_ok = False
    session.commit()
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1  # degradation alerts on the first bad read


def test_fleet_watch_recovery_needs_two_good_reads_not_one(tmp_path):
    engine = db.make_engine(str(tmp_path / "r20_2.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, last_reported_freeradius_ok=False)
    session.add(site)
    _seed_fresh_crl(session, site)
    session.commit()

    alerts = []
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1  # CRITICAL alerted immediately

    site.last_reported_freeradius_ok = True
    session.commit()

    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1  # one good read: still not announced

    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 2  # second consecutive good read: confirmed


def test_fleet_watch_recovery_resets_if_it_regresses_before_confirming(tmp_path):
    engine = db.make_engine(str(tmp_path / "r20_3.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, last_reported_freeradius_ok=False)
    session.add(site)
    _seed_fresh_crl(session, site)
    session.commit()

    alerts = []
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1

    site.last_reported_freeradius_ok = True
    session.commit()
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1  # pending recovery, not yet announced

    # Regresses again before the second confirming read -- pending count
    # must reset, not carry over once it goes good again.
    site.last_reported_freeradius_ok = False
    session.commit()
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1  # still CRITICAL, same as last alerted -- no new alert

    site.last_reported_freeradius_ok = True
    session.commit()
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1  # first good read again after the reset -- not confirmed yet

    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 2  # second consecutive good read -- now confirmed


def test_fleet_watch_alert_text_names_changed_field(tmp_path):
    engine = db.make_engine(str(tmp_path / "r20_4.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    site = _site(last_seen_at=now, last_reported_freeradius_ok=True)
    session.add(site)
    _seed_fresh_crl(session, site)
    session.commit()

    alerts = []
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert alerts == []

    site.last_reported_freeradius_ok = False
    session.commit()
    fleet_watch.check_and_alert(session, alerts.append, now=now)
    assert len(alerts) == 1
    assert "freeradius_ok" in alerts[0]
    assert "True" in alerts[0] and "False" in alerts[0]
