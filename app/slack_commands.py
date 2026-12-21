"""Read-only Slack slash commands (deploy/SLACK-INTEGRATION-DESIGN.md
Part 2). Deliberately read-only -- revoke/suspend/force-CRL-push stay
admin-UI-only. This project has already shipped a revoke-without-push and
a reload-vs-restart incident from confirm-less destructive actions; a
Slack command typed in a channel, answerable by anyone with channel
access, is a worse place to add a third.

Each function returns plain text for a Slack response payload -- no
FastAPI/session dependency, so these are testable the same way
app/fleet_health.py and app/health_findings.py are (pure functions over
plain values).
"""

from __future__ import annotations

import datetime
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crl_health, fleet_health, health_findings, root_key_check, timer_audit
from app.db import Certificate, CertStatus

DEFAULT_EXPIRING_DAYS = 30

# Keyword -> subcommand, for free-text phrasing ("how's the fleet doing?").
# No LLM/API key -- a fixed admin vocabulary doesn't need one, and this stays
# auditable (same reasoning as the read-only-only decision in this module's
# docstring: predictable behavior over a flexible but opaque one).
_KEYWORDS = {
    "help": ("help", "command"),
    "status": ("status", "fleet", "doing", "overview"),
    "health": ("health", "issue", "problem", "warning", "wrong"),
    "expiring": ("expir", "renew"),
    "site": ("site",),
}


def parse_freetext(text: str) -> tuple[str, str]:
    """Map a free-text query to (subcommand, arg). Falls back to "" (usage
    text) when nothing matches -- never guesses into a wrong command."""
    lowered = text.lower()
    for subcommand, keywords in _KEYWORDS.items():
        if any(k in lowered for k in keywords):
            if subcommand == "expiring":
                match = re.search(r"\d+", text)
                return subcommand, match.group() if match else ""
            if subcommand == "site":
                words = text.split()
                # drop the trigger word itself ("site freeradius1" -> "freeradius1")
                rest = [w for w in words if w.lower() != "site"]
                return subcommand, " ".join(rest)
            return subcommand, ""
    return "", ""


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _aware(dt: datetime.datetime) -> datetime.datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=datetime.timezone.utc)


def cmd_help() -> str:
    return (
        "Commands:\n"
        "  /certmanager status -- fleet summary\n"
        "  /certmanager health -- CRL + /health warnings\n"
        "  /certmanager expiring [days] -- certs expiring soon (default 30)\n"
        "  /certmanager site <name> -- one site's detail\n"
        "Free text also works, e.g. \"how's the fleet doing\", \"any issues\", "
        "\"what's expiring in 10 days\", \"site freeradius1\"."
    )


def _site_detail_lines(health) -> list[str]:
    agent_version = health.agent_version or "unknown"
    agent_version = agent_version[:12] if len(agent_version) > 12 else agent_version
    return [
        f"{health.name} ({health.radius_cn}): {health.status.value}",
        f"  last checkin: {round(health.minutes_since_checkin)}min ago" if health.minutes_since_checkin is not None else "  never checked in",
        f"  freeradius_ok: {health.freeradius_ok}",
        f"  CRL hours remaining: {round(health.crl_hours_remaining)}" if health.crl_hours_remaining is not None else "  CRL hours remaining: unknown",
        f"  server cert days remaining: {round(health.server_cert_days_remaining)}" if health.server_cert_days_remaining is not None else "  server cert days remaining: unknown",
        f"  agent version: {agent_version} (behind: {health.agent_behind})",
    ]


def cmd_status(session: Session) -> str:
    results = fleet_health.evaluate_fleet(session)
    if not results:
        return "No sites registered."
    counts: dict[str, int] = {}
    for h in results:
        counts[h.status.value] = counts.get(h.status.value, 0) + 1
    summary = ", ".join(f"{n} {status}" for status, n in sorted(counts.items()))
    lines = [f"Fleet: {summary}", ""]
    for h in results:
        lines.extend(_site_detail_lines(h))
        lines.append("")
    return "\n".join(lines).rstrip()


def cmd_health(session: Session, root_cert, pki_path) -> str:
    rk_check = root_key_check.check_root_key_absence(pki_path, root_cert) if root_cert else None
    t_status = timer_audit.read_timer_audit(pki_path.parent)
    warnings = health_findings.current_warnings(rk_check, t_status)
    crl = crl_health.get_health(session)
    lines = []
    if crl.is_critical:
        lines.append(f"CRITICAL: CRL (hours remaining: {crl.hours_remaining})")
    if warnings:
        lines.extend(f"  - {w}" for w in warnings)
    if not lines:
        return "All clear -- no /health warnings, CRL healthy."
    return "Findings:\n" + "\n".join(lines)


def cmd_expiring(session: Session, days: int = DEFAULT_EXPIRING_DAYS) -> str:
    now = _now()
    cutoff = now + datetime.timedelta(days=days)
    candidates = session.scalars(
        select(Certificate).where(
            Certificate.status == CertStatus.active,
            Certificate.cert_type == "client",
        )
    ).all()
    due = sorted(
        (c for c in candidates if _aware(c.expires_at) <= cutoff),
        key=lambda c: c.expires_at,
    )
    if not due:
        return f"No active certificates expiring within {days} days."
    lines = [f"{len(due)} certificate{'s' if len(due) != 1 else ''} expiring within {days} days:"]
    for c in due:
        days_left = (_aware(c.expires_at) - now).days
        when = f"in {days_left}d" if days_left >= 0 else "EXPIRED"
        who = f" ({c.employee_name})" if c.employee_name else ""
        lines.append(f"  {c.cn}{who} -- {when}")
    return "\n".join(lines)


def _normalize(text: str) -> str:
    """Strip spaces/punctuation so "freeradius 2" matches "freeradius2"."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def cmd_site(session: Session, name: str) -> str:
    if not name:
        return "Usage: /certmanager site <name>"
    needle = _normalize(name)
    matches = [
        h for h in fleet_health.evaluate_fleet(session)
        if needle in _normalize(h.name) or needle in _normalize(h.radius_cn)
    ]
    if not matches:
        return f"No site matching \"{name}\"."
    if len(matches) > 1:
        names = ", ".join(h.name for h in matches)
        return f"{len(matches)} sites match \"{name}\": {names}. Be more specific."
    return "\n".join(_site_detail_lines(matches[0]))
