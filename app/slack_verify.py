"""Slack request signature verification (deploy/SLACK-INTEGRATION-DESIGN.md
Part 2). Slack's own documented scheme: HMAC-SHA256 over
"v0:{timestamp}:{raw_body}" using the app's signing secret, compared
against the X-Slack-Signature header. A replayed old request is rejected
by age, independent of signature validity -- Slack recommends 5 minutes;
this project's own incident history (reload-vs-restart, revoke-without-
push) is reason enough not to trust a single check alone for anything
that will eventually gate real answers about live certs/sites.
"""

from __future__ import annotations

import hashlib
import hmac
import time

MAX_REQUEST_AGE_SECONDS = 60 * 5


def verify_slack_signature(
    signing_secret: str,
    timestamp: str,
    body: bytes,
    signature: str,
    now: float | None = None,
) -> bool:
    now = now if now is not None else time.time()

    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(now - ts) > MAX_REQUEST_AGE_SECONDS:
        return False

    basestring = f"v0:{timestamp}:".encode() + body
    computed = "v0=" + hmac.new(
        signing_secret.encode(), basestring, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(computed, signature or "")
