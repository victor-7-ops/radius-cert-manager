"""Round 11 Y1: scheduled-job last-run telemetry. The whole point is
that a timer that was never enabled must show as overdue, not be absent
-- a mechanism that only records successes can't tell "never ran" from
"nothing to show"."""

import datetime

from app import db, job_health


def test_never_run_job_is_overdue(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    results = job_health.evaluate_job_health(session, now)

    assert len(results) == len(job_health.JOB_INTERVALS)
    for job in results:
        assert job.overdue is True
        assert job.last_run_at is None
        assert job.last_success is None


def test_stale_run_is_overdue(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    stale = now - datetime.timedelta(days=2)
    db.record_job_run(session, "expiry_alerts", success=True, now=stale)

    results = {job.name: job for job in job_health.evaluate_job_health(session, now)}
    assert results["expiry_alerts"].overdue is True
    assert results["expiry_alerts"].last_run_at == stale


def test_recent_successful_run_is_not_overdue(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    recent = now - datetime.timedelta(minutes=5)
    db.record_job_run(session, "expiry_alerts", success=True, now=recent)

    results = {job.name: job for job in job_health.evaluate_job_health(session, now)}
    assert results["expiry_alerts"].overdue is False
    assert results["expiry_alerts"].last_success is True


def test_recent_but_failed_run_is_overdue(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    recent = now - datetime.timedelta(minutes=5)
    db.record_job_run(session, "fleet_watch", success=False, now=recent)

    results = {job.name: job for job in job_health.evaluate_job_health(session, now)}
    assert results["fleet_watch"].overdue is True
    assert results["fleet_watch"].last_success is False


def test_record_job_run_upserts_not_appends(tmp_path):
    engine = db.make_engine(str(tmp_path / "t.db"))
    db.init_db(engine)
    session = db.make_session_factory(engine)()

    now = datetime.datetime.now(datetime.timezone.utc)
    db.record_job_run(session, "retention", success=True, now=now - datetime.timedelta(days=1))
    db.record_job_run(session, "retention", success=True, now=now)

    rows = session.query(db.ScheduledJobRun).filter_by(name="retention").all()
    assert len(rows) == 1
    assert rows[0].last_run_at.replace(tzinfo=datetime.timezone.utc) == now
