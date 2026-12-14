from pathlib import Path

from scripts.check_timer_units import categorize, list_expected_timers, parse_installed_timers


def test_list_expected_timers_reads_deploy_dir(tmp_path: Path):
    (tmp_path / "foo.timer").write_text("")
    (tmp_path / "bar.timer").write_text("")
    (tmp_path / "foo.service").write_text("")
    assert list_expected_timers(tmp_path) == {"foo", "bar"}


def test_parse_installed_timers_from_systemctl_output():
    output = (
        "certmanager-crl.timer        enabled enabled\n"
        "certmanager-canary.timer     enabled enabled\n"
        "apt-daily.timer              enabled enabled\n"
    )
    assert parse_installed_timers(output) == {"certmanager-crl", "certmanager-canary", "apt-daily"}


def test_parse_installed_timers_ignores_blank_lines():
    assert parse_installed_timers("\n\n  \n") == set()


def test_categorize_expected_not_installed():
    expected = {"certmanager-crl", "certmanager-backup", "retention"}
    installed = {"certmanager-crl"}
    result = categorize(expected, installed, enabled={"certmanager-crl": "enabled"}, failed={})
    assert result["expected_not_installed"] == ["certmanager-backup", "retention"]
    assert result["orphans"] == []
    assert result["not_enabled_or_failing"] == []


def test_categorize_orphans_only_flags_owned_prefixes():
    expected = {"certmanager-crl"}
    # certmanager-old-removed-job is "owned" (matches our prefix) and
    # unexpected -> orphan. apt-daily is unrelated system cruft -> ignored.
    installed = {"certmanager-crl", "certmanager-old-removed-job", "apt-daily"}
    result = categorize(expected, installed, enabled={"certmanager-crl": "enabled"}, failed={})
    assert result["orphans"] == ["certmanager-old-removed-job"]


def test_categorize_not_enabled_or_failing():
    expected = {"certmanager-crl", "certmanager-backup"}
    installed = {"certmanager-crl", "certmanager-backup"}
    enabled = {"certmanager-crl": "enabled", "certmanager-backup": "disabled"}
    result = categorize(expected, installed, enabled, failed={})
    assert result["not_enabled_or_failing"] == ["certmanager-backup"]


def test_categorize_enabled_but_failing():
    expected = {"certmanager-backup"}
    installed = {"certmanager-backup"}
    enabled = {"certmanager-backup": "enabled"}
    failed = {"certmanager-backup": True}
    result = categorize(expected, installed, enabled, failed)
    assert result["not_enabled_or_failing"] == ["certmanager-backup"]


def test_categorize_clean_reports_all_empty():
    expected = {"certmanager-crl"}
    installed = {"certmanager-crl"}
    enabled = {"certmanager-crl": "enabled"}
    result = categorize(expected, installed, enabled, failed={"certmanager-crl": False})
    assert result == {"expected_not_installed": [], "orphans": [], "not_enabled_or_failing": []}
