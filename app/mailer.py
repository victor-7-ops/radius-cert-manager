"""Outbound SMTP for W3 self-service enrollment (Round 16/17). One channel,
same opt-in shape as app.main._alert's webhook: smtp_host unset means
send_enrollment_email is a no-op that returns False, never a hard
dependency on a relay existing (deploy/W3-SELF-SERVICE-ENROLLMENT-DESIGN.md).

Round 17: the body used to be a three-line inline string with a bare link
and no sender -- exactly credential-phishing-shaped. It now lives in
templates/email_enrollment.txt (plain text only -- an HTML button is MORE
phishing-shaped, not less) and must read as legitimate: named sender,
why the recipient is getting it, what the link actually does, a real
expiry, single-use, who to verify with, and an explicit "we will never
ask for your password" line, because this message is itself training
people what legitimate looks like.

Still deliberately minimal on the OTHER axis -- no device identifiers, no
serial numbers, no subsidiary. The recipient's own name is enough to show
it's for them; everything else is data that doesn't need to be in a
mailbox.
"""

from __future__ import annotations

import datetime
import logging
import smtplib
from email.message import EmailMessage
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from app.config import Settings

logger = logging.getLogger("certmanager")

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)), autoescape=False,
    trim_blocks=True, lstrip_blocks=True,
)


def _format_expiry(dt: datetime.datetime) -> str:
    # Avoid %-d/%-I strftime flags -- glibc-only, not portable to Windows.
    hour12 = dt.hour % 12 or 12
    ampm = "AM" if dt.hour < 12 else "PM"
    tz = f" {dt.tzname()}" if dt.tzinfo else ""
    return f"{dt:%A, %B} {dt.day}, {dt.year} at {hour12}:{dt.minute:02d} {ampm}{tz}"


def render_enrollment_email(
    settings: Settings, display_name: str, enroll_url: str, expires_at: datetime.datetime,
    device_type: str | None = None,
) -> str:
    template = _env.get_template("email_enrollment.txt")
    return template.render(
        display_name=display_name,
        sender_team=settings.smtp_sender_team,
        enroll_url=enroll_url,
        expires_at=_format_expiry(expires_at),
        verification_contact=settings.smtp_verification_contact,
        # Device category only (phone/laptop), never a serial, model or
        # MAC -- same "no identifiers" line as the rest of this module,
        # just enough to make the message read as expected rather than
        # generic.
        device_noun=(device_type or "device").lower(),
    )


def send_enrollment_email(
    settings: Settings, to_address: str, display_name: str, enroll_url: str, expires_at: datetime.datetime,
    device_type: str | None = None,
) -> bool:
    """Returns True if a send was attempted and didn't raise, False if
    SMTP isn't configured. Never raises -- a failed send is logged and
    reported to the caller as False, same as a webhook delivery failure."""
    if not settings.smtp_host or not settings.smtp_from:
        return False

    message = EmailMessage()
    message["Subject"] = settings.smtp_subject
    message["From"] = settings.smtp_from
    if settings.smtp_reply_to:
        message["Reply-To"] = settings.smtp_reply_to
    message["To"] = to_address
    message.set_content(render_enrollment_email(settings, display_name, enroll_url, expires_at, device_type))

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            if settings.smtp_use_tls:
                smtp.starttls()
            if settings.smtp_user and settings.smtp_password:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(message)
        return True
    except Exception:
        logger.exception("failed to send enrollment email to %s", to_address)
        return False
