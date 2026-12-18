"""Scheduled fleet evaluation + alerting (HANDOFF-FLEET.md §5.1). Driven
by scripts/fleet_watch.py on a systemd timer — staleness alerts must not
depend on someone having the /health page open (§5.1's whole point).

TRAP (§5.1): a site stuck at WARN/CRITICAL/SILENT must fire exactly one
alert, not one per scheduler run for as long as it stays that way.
Site.last_alerted_status makes this edge-triggered: alert only on a
transition into a worse status, and again on recovery back to OK so a
regression after a fix is still visible.

Round 20: this used to be the only caller of alerting from two
independent processes (this script and scripts/canary_probe.py, which
called the same thing via app.state.run_fleet_watch()) -- with both
timers on the same 15-minute cadence they occasionally landed in the
same second, producing duplicate Slack posts and status flapping when
one process read canary results mid-write by the other. canary_probe.py
no longer calls this; this is now the sole alerter. Also added this
round: hysteresis on recovery (a flapping signal shouldn't announce
"fixed" on a single lucky read) and alert text that names the field that
actually changed, not just a status word.
"""

from __future__ import annotations

import datetime
import json

from sqlalchemy.orm import Session

from app import db, fleet_health

_STATUS_RANK = {
    fleet_health.SiteStatus.ok: 0,
    fleet_health.SiteStatus.warn: 1,
    fleet_health.SiteStatus.critical: 2,
    fleet_health.SiteStatus.silent: 3,
}

# The fields worth naming in an alert when they're the ones that actually
# flipped. Anything that changed status without flipping one of these
# (e.g. server_cert_days_remaining crossing a threshold, a missed-checkin
# count) falls back to the plain status-transition message below.
SIGNAL_FIELDS = [
    "freeradius_ok",
    "canary_ok",
    "revoked_canary_ok",
    "crl_is_current",
    "agent_behind",
    "release_drift_clean",
]


def _signals(health: fleet_health.SiteHealth) -> dict:
    return {f: getattr(health, f) for f in SIGNAL_FIELDS}


def _diff_lines(prev_signals: dict | None, new_signals: dict) -> list[str]:
    if prev_signals is None:
        return []
    return [
        f"{field} {prev_signals.get(field)!r}→{new_v!r}"
        for field, new_v in new_signals.items()
        if prev_signals.get(field) != new_v
    ]


def check_and_alert(
    session: Session,
    alert_fn,
    now: datetime.datetime | None = None,
) -> list[fleet_health.SiteHealth]:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    results = fleet_health.evaluate_fleet(session, now)

    announced = []
    for health in results:
        site = session.get(db.Site, health.site_id)
        previous = site.last_alerted_status or fleet_health.SiteStatus.ok.value
        new_signals = _signals(health)

        if health.status.value == previous:
            # Nothing to announce. Any pending (not-yet-confirmed) recovery
            # that didn't hold is cancelled -- a single good read sandwiched
            # between bad ones must not count toward the two-in-a-row bar.
            site.pending_recovery_count = 0
            # Still refresh the signal snapshot even without an alert, so
            # the NEXT real alert's field diff is measured against the
            # most recent known-good baseline rather than whatever was
            # last actually announced (which could be stale or, for a
            # site that's never alerted before, nonexistent).
            site.last_alerted_signals = json.dumps(new_signals)
            continue

        prev_rank = _STATUS_RANK[fleet_health.SiteStatus(previous)]
        new_rank = _STATUS_RANK[health.status]

        if new_rank > prev_rank:
            # Degradation: alert on the first observation, no latency on
            # bad news.
            site.pending_recovery_count = 0
            _announce(site, health, new_signals, announced)
        else:
            # Improvement: require two consecutive improved-or-better
            # reads before announcing, so one evaluation that happened to
            # land on a clean moment can't be reported as "fixed".
            site.pending_recovery_count = (site.pending_recovery_count or 0) + 1
            if site.pending_recovery_count >= 2:
                site.pending_recovery_count = 0
                _announce(site, health, new_signals, announced)
            # else: stays pending. last_alerted_status/signals are
            # deliberately NOT updated yet, so a regression before the
            # second confirming read is still measured against the
            # original (worse) alerted state.

    if announced:
        # One message for the whole run, not one per site (§5.1 TRAP —
        # the same Slack-silently-swallows-text/plain lesson from
        # app/expiry_alerts.py applies to how this message is shaped,
        # even though the JSON-body fix itself lives in the shared
        # alert_fn this reuses).
        lines = [f"{h['name']} ({h['radius_cn']}): {h['text']}" for h in announced]
        alert_fn("Fleet status changed:\n" + "\n".join(lines))

    session.commit()
    return [a["health"] for a in announced]


def _announce(site: db.Site, health: fleet_health.SiteHealth, new_signals: dict, announced: list) -> None:
    prev_signals = json.loads(site.last_alerted_signals) if site.last_alerted_signals else None
    diffs = _diff_lines(prev_signals, new_signals)
    previous_status = site.last_alerted_status or fleet_health.SiteStatus.ok.value
    text = ", ".join(diffs) if diffs else f"{previous_status}→{health.status.value}"

    site.last_alerted_status = health.status.value
    site.last_alerted_signals = json.dumps(new_signals)

    announced.append({"health": health, "name": health.name, "radius_cn": health.radius_cn, "text": text})
