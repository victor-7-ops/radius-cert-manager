"""Round 11 Y1 (2026-12-10): is each deploy/ systemd timer actually
enabled and firing? Nobody inside the app could answer that before this
-- app/expiry_alerts.py and the Health page both claimed "no scheduler"
while deploy/ held eleven timer units. The jobs were built; whether they
run on the hub was unverifiable without SSH.

JOB_INTERVALS below is read by hand off each job's own .timer file in
deploy/ (OnCalendar/OnUnitActiveSec) -- not parsed from it. Parsing
systemd calendar syntax generically isn't worth it for eleven known
entries, but it does mean this dict can drift from the .timer files if
one changes and this doesn't.

A job with no ScheduledJobRun row is "never run" (db.ScheduledJobRun.name
not in the table), which must report exactly like a job whose last run
is older than its interval -- both say the timer isn't doing its job.
backup_push.sh (plain shell, no DB access) and scripts/restore_check.py
(opens the backup's DB, not the live one) can't self-stamp this way;
they're deliberately left out of this registry -- see Y3's hub commands
for how those two get checked instead. Also out: deploy/backup.timer and
deploy/crl-refresh.timer, which have no matching .service file in
deploy/ at all -- found while building this, flagged for Y3 rather than
guessed at here.
"""

from __future__ import annotations

import dataclasses
import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import ScheduledJobRun

JOB_INTERVALS: dict[str, datetime.timedelta] = {
    "expiry_alerts": datetime.timedelta(days=1),
    "fleet_watch": datetime.timedelta(minutes=15),
    "canary": datetime.timedelta(minutes=15),
    "crl_regen": datetime.timedelta(days=1),
    "daily_digest": datetime.timedelta(days=1),
    "policy_refresh": datetime.timedelta(hours=4),
    "retention": datetime.timedelta(days=1),
}


@dataclasses.dataclass
class JobStatus:
    name: str
    last_run_at: datetime.datetime | None
    last_success: bool | None
    expected_interval: datetime.timedelta
    overdue: bool


def _aware(dt: datetime.datetime) -> datetime.datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def evaluate_job_health(session: Session, now: datetime.datetime | None = None) -> list[JobStatus]:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    rows = {row.name: row for row in session.scalars(select(ScheduledJobRun))}

    results = []
    for name, interval in JOB_INTERVALS.items():
        row = rows.get(name)
        if row is None:
            results.append(JobStatus(name=name, last_run_at=None, last_success=None, expected_interval=interval, overdue=True))
            continue
        last_run_at = _aware(row.last_run_at)
        overdue = (now - last_run_at) > interval or not row.last_success
        results.append(JobStatus(name=name, last_run_at=last_run_at, last_success=row.last_success, expected_interval=interval, overdue=overdue))
    return results
