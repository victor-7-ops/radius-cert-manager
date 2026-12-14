import datetime
import json

from app.timer_audit import read_timer_audit


def test_missing_file_reports_missing(tmp_path):
    result = read_timer_audit(tmp_path)
    assert result.missing is True
    assert result.clean is False


def test_fresh_clean_result(tmp_path):
    now = datetime.datetime.now(datetime.timezone.utc)
    (tmp_path / "timer_audit.json").write_text(json.dumps({
        "checked_at": now.isoformat(),
        "expected_not_installed": [],
        "orphans": [],
        "not_enabled_or_failing": [],
    }))
    result = read_timer_audit(tmp_path, now=now)
    assert result.missing is False
    assert result.stale is False
    assert result.clean is True


def test_stale_result_flagged(tmp_path):
    old = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)
    (tmp_path / "timer_audit.json").write_text(json.dumps({
        "checked_at": old.isoformat(),
        "expected_not_installed": [],
        "orphans": [],
        "not_enabled_or_failing": [],
    }))
    result = read_timer_audit(tmp_path)
    assert result.stale is True
    assert result.clean is False


def test_drift_categories_surface_and_mark_unclean(tmp_path):
    now = datetime.datetime.now(datetime.timezone.utc)
    (tmp_path / "timer_audit.json").write_text(json.dumps({
        "checked_at": now.isoformat(),
        "expected_not_installed": ["certmanager-backup"],
        "orphans": ["certmanager-old-job"],
        "not_enabled_or_failing": ["certmanager-crl"],
    }))
    result = read_timer_audit(tmp_path, now=now)
    assert result.expected_not_installed == ["certmanager-backup"]
    assert result.orphans == ["certmanager-old-job"]
    assert result.not_enabled_or_failing == ["certmanager-crl"]
    assert result.clean is False
