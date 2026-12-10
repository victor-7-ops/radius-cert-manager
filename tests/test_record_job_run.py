"""Round 12 Z1: scripts/record_job_run.py is how a plain-shell job
(backup_push.sh) or a script that opens a different DB (restore_check.py)
leaves a ScheduledJobRun trace. The critical property: a recorder-only
failure (DB locked, absent, whatever) must never make an otherwise
successful job look failed -- it exits 0 and logs loudly instead."""

import importlib.util
import sys
from pathlib import Path

from app import db

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "record_job_run.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("record_job_run", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_records_success(app_settings, monkeypatch):
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)

    module = _load_module()
    monkeypatch.setattr(sys, "argv", ["record_job_run.py", "backup", "--success"])
    rc = module.main()
    assert rc == 0

    session = db.make_session_factory(engine)()
    row = session.get(db.ScheduledJobRun, "backup")
    assert row is not None
    assert row.last_success is True


def test_records_failure(app_settings, monkeypatch):
    engine = db.make_engine(str(app_settings.db_path))
    db.init_db(engine)

    module = _load_module()
    monkeypatch.setattr(sys, "argv", ["record_job_run.py", "restore_check", "--failure"])
    rc = module.main()
    assert rc == 0

    session = db.make_session_factory(engine)()
    row = session.get(db.ScheduledJobRun, "restore_check")
    assert row is not None
    assert row.last_success is False


def test_bad_args_exits_nonzero_without_touching_db(app_settings, monkeypatch, capsys):
    module = _load_module()
    monkeypatch.setattr(sys, "argv", ["record_job_run.py", "backup"])
    rc = module.main()
    assert rc == 1


def test_recorder_failure_exits_zero_and_logs_loudly(app_settings, monkeypatch, capsys):
    """The actual safety guarantee: if writing the telemetry row itself
    blows up (DB path bogus here, standing in for "locked" or "absent"
    on a real host), the real job's success must not be reported as a
    failure just because the recorder broke."""
    module = _load_module()
    monkeypatch.setenv("DB_PATH", "/definitely/does/not/exist/certmanager.db")
    monkeypatch.setattr(sys, "argv", ["record_job_run.py", "backup", "--success"])

    rc = module.main()

    assert rc == 0
    captured = capsys.readouterr()
    assert "FAILED to record" in captured.err
    assert "does NOT reflect on whether the actual job succeeded" in captured.err
