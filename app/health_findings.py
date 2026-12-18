"""Health-page warning alerting (deploy/SLACK-INTEGRATION-DESIGN.md Part 1).

Edge-triggered like app/fleet_watch.py: alert only when a NEW warning
appears on /health, not every run while it's still there, and alert again
when one clears. Both bugs this round actually needed fixing (the
duplicate fleet alerter, the timer-location mismatch) were only caught
because someone happened to read /health by hand -- this closes that gap
without turning into a repost-everything-every-run spam source.
"""

from __future__ import annotations

import json

from sqlalchemy import String
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.db import Base
from app.root_key_check import RootKeyCheckResult
from app.timer_audit import TimerAuditResult


class HealthFindingsState(Base):
    """Single-row table: the set of /health warnings as of the last alert."""

    __tablename__ = "health_findings_state"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: "singleton")
    last_warnings: Mapped[str | None] = mapped_column(String, nullable=True)  # JSON list[str]


def _get_or_create(session: Session) -> HealthFindingsState:
    state = session.get(HealthFindingsState, "singleton")
    if state is None:
        state = HealthFindingsState(id="singleton")
        session.add(state)
        session.flush()
    return state


def current_warnings(
    root_key_check: RootKeyCheckResult | None,
    timer_status: TimerAuditResult,
) -> list[str]:
    """Same conditions app/templates/health.html renders, expressed as plain
    strings so they can be diffed and posted -- reads /health's own computed
    results rather than re-deriving the checks, so this can never disagree
    with what a human looking at the page actually sees."""
    warnings = []

    if root_key_check is not None and root_key_check.root_key_found:
        warnings.append(
            f"CRITICAL: root CA private key found on host ({', '.join(root_key_check.matched_paths)})"
        )

    if timer_status.missing:
        warnings.append("timer install audit has never run on this host")
    elif timer_status.stale:
        warnings.append(f"timer install audit is stale (last checked {timer_status.checked_at})")
    elif not timer_status.clean:
        if timer_status.expected_not_installed:
            warnings.append(
                "timer(s) expected but not installed: " + ", ".join(timer_status.expected_not_installed)
            )
        if timer_status.orphans:
            warnings.append(
                "orphan timer(s) installed but not expected: " + ", ".join(timer_status.orphans)
            )
        if timer_status.not_enabled_or_failing:
            warnings.append(
                "timer(s) not enabled or failing: " + ", ".join(timer_status.not_enabled_or_failing)
            )

    return warnings


def check_and_alert(
    session: Session,
    root_key_check: RootKeyCheckResult | None,
    timer_status: TimerAuditResult,
    alert_fn,
) -> list[str]:
    state = _get_or_create(session)
    previous = set(json.loads(state.last_warnings)) if state.last_warnings else set()
    current = set(current_warnings(root_key_check, timer_status))

    new = sorted(current - previous)
    cleared = sorted(previous - current)

    if new:
        alert_fn("NEW /health finding(s):\n" + "\n".join(f"  - {w}" for w in new))
    if cleared:
        alert_fn("/health finding(s) cleared:\n" + "\n".join(f"  - {w}" for w in cleared))

    state.last_warnings = json.dumps(sorted(current))
    session.commit()
    return new
