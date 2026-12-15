"""W3 outbound SMTP (Round 16): opt-in, never a hard dependency on a relay.
Round 17: body content must read as legitimate, not phishing-shaped, and
must never leak device/cert/subsidiary data."""

from __future__ import annotations

import datetime
from unittest import mock

from app import mailer
from app.config import Settings

EXPIRES = datetime.datetime(2026, 12, 22, 14, 30, tzinfo=datetime.timezone.utc)
URL = "https://certmanager.topline.ph/enroll/abc123xyz"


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
    assert mailer.send_enrollment_email(settings, "person@topline.ph", "Juan Dela Cruz", URL, EXPIRES) is False


def test_send_uses_configured_relay(tmp_path):
    settings = _settings(tmp_path, smtp_host="smtp.example.com", smtp_from="noreply@topline.ph")
    with mock.patch("smtplib.SMTP") as smtp_cls:
        instance = smtp_cls.return_value.__enter__.return_value
        result = mailer.send_enrollment_email(settings, "person@topline.ph", "Juan Dela Cruz", URL, EXPIRES)
    assert result is True
    instance.send_message.assert_called_once()


def test_send_failure_returns_false_not_raises(tmp_path):
    settings = _settings(tmp_path, smtp_host="smtp.example.com", smtp_from="noreply@topline.ph")
    with mock.patch("smtplib.SMTP", side_effect=OSError("connection refused")):
        result = mailer.send_enrollment_email(settings, "person@topline.ph", "Juan Dela Cruz", URL, EXPIRES)
    assert result is False


def test_rendered_body_contains_url_exactly_once(tmp_path):
    settings = _settings(tmp_path)
    body = mailer.render_enrollment_email(settings, "Juan Dela Cruz", URL, EXPIRES)
    assert body.count(URL) == 1


def test_rendered_body_expiry_matches_token_expiry(tmp_path):
    settings = _settings(tmp_path)
    body = mailer.render_enrollment_email(settings, "Juan Dela Cruz", URL, EXPIRES)
    assert "Tuesday, December 22, 2026 at 2:30 PM" in body


def test_rendered_body_has_no_device_or_subsidiary_data(tmp_path):
    settings = _settings(tmp_path)
    body = mailer.render_enrollment_email(settings, "Juan Dela Cruz", URL, EXPIRES)
    for leaked in ("serial", "subsidiary", "topline-fr", "EMP-"):
        assert leaked.lower() not in body.lower()


def test_rendered_body_omits_contact_line_when_unset(tmp_path):
    settings = _settings(tmp_path)  # smtp_verification_contact unset
    body = mailer.render_enrollment_email(settings, "Juan Dela Cruz", URL, EXPIRES)
    assert "Verify it with" not in body


def test_rendered_body_includes_contact_line_when_set(tmp_path):
    settings = _settings(tmp_path, smtp_verification_contact="helpdesk@topline.ph")
    body = mailer.render_enrollment_email(settings, "Juan Dela Cruz", URL, EXPIRES)
    assert "Verify it with helpdesk@topline.ph" in body
