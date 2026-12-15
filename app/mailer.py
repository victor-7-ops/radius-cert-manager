"""Outbound SMTP for W3 self-service enrollment (Round 16). One channel,
same opt-in shape as app.main._alert's webhook: smtp_host unset means
send_enrollment_email is a no-op that returns False, never a hard
dependency on a relay existing (deploy/W3-SELF-SERVICE-ENROLLMENT-DESIGN.md).

Body is deliberately minimal -- a link and nothing else. No certificate
details, no device identifiers: the message itself must not become a
second thing worth phishing for.
"""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from app.config import Settings

logger = logging.getLogger("certmanager")


def send_enrollment_email(settings: Settings, to_address: str, enroll_url: str) -> bool:
    """Returns True if a send was attempted and didn't raise, False if
    SMTP isn't configured. Never raises -- a failed send is logged and
    reported to the caller as False, same as a webhook delivery failure."""
    if not settings.smtp_host or not settings.smtp_from:
        return False

    message = EmailMessage()
    message["Subject"] = "Set up your Topline network access"
    message["From"] = settings.smtp_from
    message["To"] = to_address
    message.set_content(
        "Use this link to set up your device for the Topline network:\n\n"
        f"{enroll_url}\n\n"
        "This link is single-use and expires in 7 days."
    )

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
