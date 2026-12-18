"""Edge-triggered /health warning alerting (deploy/SLACK-INTEGRATION-DESIGN.md
Part 1): a warning must alert exactly once when it appears, exactly once
when it clears, never on every run while it's standing."""

import datetime

from app import db, health_findings
from app.root_key_check import RootKeyCheckResult
from app.timer_audit import TimerAuditResult


def _clean_timer_status(now=None) -> TimerAuditResult:
    return TimerAuditResult(
        checked_at=now or datetime.datetime.now(datetime.timezone.utc),
        expected_not_installed=[], orphans=[], not_enabled_or_failing=[],
        stale=False, missing=False,
    )


def _drifted_timer_status(now=None) -> TimerAuditResult:
    return TimerAuditResult(
        checked_at=now or datetime.datetime.now(datetime.timezone.utc),
        expected_not_installed=["release-drift-check"], orphans=[], not_enabled_or_failing=[],
        stale=False, missing=False,
    )


def test_no_alert_when_nothing_wrong(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    alerts = []
    new = health_findings.check_and_alert(session, None, _clean_timer_status(), alerts.append)

    assert new == []
    assert alerts == []


def test_alerts_once_when_new_warning_appears(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    alerts = []
    health_findings.check_and_alert(session, None, _clean_timer_status(), alerts.append)
    assert alerts == []

    new = health_findings.check_and_alert(session, None, _drifted_timer_status(), alerts.append)
    assert len(alerts) == 1
    assert "release-drift-check" in alerts[0]
    assert len(new) == 1

    # Second run, same warning still standing -- must NOT alert again.
    health_findings.check_and_alert(session, None, _drifted_timer_status(), alerts.append)
    assert len(alerts) == 1


def test_alerts_again_when_warning_clears(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    alerts = []
    health_findings.check_and_alert(session, None, _drifted_timer_status(), alerts.append)
    assert len(alerts) == 1

    health_findings.check_and_alert(session, None, _clean_timer_status(), alerts.append)
    assert len(alerts) == 2
    assert "cleared" in alerts[1]


def test_root_key_found_is_a_warning(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    rk = RootKeyCheckResult(root_key_found=True, checked_file_count=6, matched_paths=["/data/pki/private/root.key"])

    alerts = []
    health_findings.check_and_alert(session, rk, _clean_timer_status(), alerts.append)
    assert len(alerts) == 1
    assert "root.key" in alerts[0] or "root CA private key" in alerts[0]


def test_multiple_simultaneous_new_warnings_still_one_alert_call(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    rk = RootKeyCheckResult(root_key_found=True, checked_file_count=6, matched_paths=["/data/pki/private/root.key"])

    alerts = []
    health_findings.check_and_alert(session, rk, _drifted_timer_status(), alerts.append)
    assert len(alerts) == 1  # one message for the run, not one per finding
    assert "release-drift-check" in alerts[0]
