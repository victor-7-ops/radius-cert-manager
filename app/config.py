from __future__ import annotations

from pathlib import Path

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="forbid")

    secret_key: str
    pki_path: Path
    db_path: Path
    bind_host: str
    bind_port: int = 8443

    # Optional TLS for uvicorn itself (HANDOFF-NANO-DEPLOY.md §6) — the
    # session cookie is flagged Secure, which browsers silently refuse to
    # send back over plain http:// on anything but localhost, so a
    # deployment reached directly (not behind a TLS-terminating LB) needs
    # this. Both unset (the default) means plain HTTP, same as before —
    # this never changes behavior for a deployment that doesn't opt in.
    web_ssl_keyfile: Path | None = None
    web_ssl_certfile: Path | None = None

    client_cert_days: int = 365
    # T3: spreads first-issuance expiry so a rollout week doesn't become an
    # annual mass-renewal wall. +/- this many days around client_cert_days.
    # Reissues inherit the original cert's own days instead of re-rolling
    # (see cert_service.reissue_certificate) -- a device keeps a stable
    # anniversary across renewals. Server certs and canaries have their own
    # separate issuance paths and are never jittered.
    client_cert_days_jitter: int = 35
    # U1: the current root (CN=Topline Root CA) was generated online with
    # no offline ceremony, deliberately -- it's a test root, to be
    # destroyed and replaced before production (deploy/ROOT-CA-ROTATION-
    # PLAN.md). This is an operational fact, not something derivable from
    # the cert itself, so it's a flag someone flips to False the day the
    # real root ships -- not auto-detected. Default True until then.
    root_ca_is_test: bool = True
    crl_validity_days: int = 7
    crl_regen_hours: int = 24

    server_cert_days: int = 365
    site_renewal_stagger_window_days: int = 14

    radius_host: str
    radius_ssh_key: Path
    radius_ssh_user: str = "crlpush"
    wifi_ssid: str = "Corporate-WiFi"
    # Round 13 C: app/windows_profile.py's server_names and
    # app/mobileconfig.py's tls_trusted_server_names have existed since
    # their generators were written but no caller has ever passed either
    # -- every profile issued in the field validates the signing CA but
    # accepts ANY server cert signed by it. Narrow exposure under
    # mutual-auth EAP-TLS (no password to harvest), but exactly what
    # server-name pinning exists to prevent. Empty default keeps today's
    # unpinned behavior for any deployment that hasn't set this.
    server_name_suffix: str = ""
    # Windows <ServerNames> wants real server names, not a suffix -- and
    # there's no sane DB-derivable source: a site's extra SANs
    # (SITE_EXTRA_SANS) live only in that site's local agent .env file,
    # never reported back to the hub. So this is a flat operator-set list
    # rather than derived. Semicolon-separated, e.g.
    # "radius-freeradius1.topline.internal;radius-freeradius2.topline.internal".
    windows_server_names: str = ""

    alert_webhook_url: str | None = None
    expiry_alert_days: int = 7
    initial_superadmin_user: str | None = None
    log_format: str = "text"

    # Hub self-monitoring (HANDOFF-FLEET.md §8.2) — when the hub itself is
    # down, the fleet view is down with it, so it needs a signal that
    # doesn't depend on the hub's own alerting path staying up.
    # Data retention (HANDOFF-COMPLIANCE.md §1) — all optional and unset by
    # default. Unset means "do nothing": a deployment that hasn't been told
    # a period must not start clearing data on upgrade. Only the DPO sets
    # these (OI-13); this app must never guess a value.
    cert_retention_days: int | None = None
    audit_retention_days: int | None = None
    session_retention_days: int | None = None
    # W3 (Round 16): enrollment_tokens holds employee_id + cert_serial --
    # personal data, same reasoning as the three periods above. A FOURTH
    # unset period, flagged here per the round's own instruction rather
    # than silently added: this is a new category, not folded into an
    # existing one, because its data shape (who-was-sent-what-and-when)
    # doesn't match certs/audit/sessions.
    enrollment_token_retention_days: int | None = None

    # W3 (Round 16): all optional, same opt-in shape as alert_webhook_url.
    # smtp_host unset means enroll-batch still issues tokens but skips
    # sending -- never a hard dependency on a relay existing.
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_use_tls: bool = True

    # Round 17: the enrolment email's content, not just its transport.
    # smtp_verification_contact unset means that line is omitted, not
    # rendered empty.
    smtp_subject: str = "Set up your Topline network access"
    smtp_sender_team: str = "Topline IT"
    smtp_verification_contact: str | None = None
    # A real reply-to reads more legitimate than a hard noreply@, even if
    # nobody monitors it closely. Unset means no Reply-To header at all.
    smtp_reply_to: str | None = None

    liveness_token: str | None = None
    # If set, GET /api/live/{liveness_token} returns 200 with no auth —
    # for an external check (CloudWatch Synthetics, healthchecks.io) that
    # can't hold an admin session. Unset disables the route entirely
    # (always 404), so it's opt-in, not exposed by default.

    # Part 2 (deploy/SLACK-INTEGRATION-DESIGN.md): /api/slack/commands has
    # no admin session either, same shape as liveness_token above — Slack
    # can't hold one. Authenticity instead comes from verifying Slack's
    # own HMAC request signature against this secret (app/slack_verify.py).
    # Unset disables the route entirely (always 404), same opt-in pattern.
    slack_signing_secret: str | None = None
    heartbeat_url: str | None = None
    # If set, scripts/fleet_watch.py pings this URL on every successful
    # run — a dead-man's-switch endpoint (e.g. a CloudWatch alarm fed by
    # a Lambda, or healthchecks.io). Must be a DIFFERENT alerting path
    # than alert_webhook_url: if the hub is down, it can't tell you it's
    # down over its own webhook.

    @field_validator("secret_key")
    @classmethod
    def secret_key_min_length(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters")
        return v

    @field_validator("log_format")
    @classmethod
    def validate_log_format(cls, v: str) -> str:
        v = v.lower()
        if v not in ("text", "json"):
            raise ValueError("log_format must be 'text' or 'json'")
        return v

    @field_validator("pki_path", "radius_ssh_key")
    @classmethod
    def path_must_be_absolute(cls, v: Path) -> Path:
        if not v.is_absolute():
            raise ValueError(f"path must be absolute: {v}")
        return v

    @model_validator(mode="after")
    def web_ssl_both_or_neither(self) -> "Settings":
        if bool(self.web_ssl_keyfile) != bool(self.web_ssl_certfile):
            raise ValueError("WEB_SSL_KEYFILE and WEB_SSL_CERTFILE must both be set, or both unset")
        return self


def load_settings() -> Settings:
    # Fails fast on missing/malformed env — this is intentional (handoff §11).
    return Settings()


def apple_tls_trusted_server_names(settings: Settings) -> list[str] | None:
    """Round 13 C: Apple's TLSTrustedServerNames wants a suffix-matchable
    pattern, not real names -- "*.topline.internal" pins to the domain
    without listing every site. None when unset keeps today's unpinned
    behavior (mobileconfig.py only emits the key when truthy)."""
    if not settings.server_name_suffix:
        return None
    return [f"*.{settings.server_name_suffix}"]
