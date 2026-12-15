"""W3 outbound SMTP (Round 16): opt-in, never a hard dependency on a relay."""

from __future__ import annotations

from unittest import mock

from app import mailer
from app.config import Settings


def _settings(tmp_path, **overrides):
    base = dict(
        secret_key="x" * 40, pki_path=tmp_path / "pki", db_path=tmp_path / "cm.db",
        bind_host="127.0.0.1", bind_port=8443, radius_host="127.0.0.1",
        radius_ssh_key=tmp_path / "ssh_key", radius_ssh_user="crlpush",
    )
    base.update(overrides)
    return Settings(**base)


def test_send_is_a_noop_when_smtp_not_configured(tmp_path):
    settings = _settings(tmp_path)  # smtp_host unset
    assert mailer.send_enrollment_email(settings, "person@topline.ph", "https://example/enroll/x") is False


def test_send_uses_configured_relay(tmp_path):
    settings = _settings(tmp_path, smtp_host="smtp.example.com", smtp_from="noreply@topline.ph")
    with mock.patch("smtplib.SMTP") as smtp_cls:
        instance = smtp_cls.return_value.__enter__.return_value
        result = mailer.send_enrollment_email(settings, "person@topline.ph", "https://example/enroll/x")
    assert result is True
    instance.send_message.assert_called_once()


def test_send_failure_returns_false_not_raises(tmp_path):
    settings = _settings(tmp_path, smtp_host="smtp.example.com", smtp_from="noreply@topline.ph")
    with mock.patch("smtplib.SMTP", side_effect=OSError("connection refused")):
        result = mailer.send_enrollment_email(settings, "person@topline.ph", "https://example/enroll/x")
    assert result is False
