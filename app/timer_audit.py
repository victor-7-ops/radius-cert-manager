"""Round 14 G: reads the result scripts/check_timer_units.py writes on the
host (the host script, not this app, has systemctl access -- see that
file's docstring). This module just reads and ages the JSON, same
never-reported-is-itself-a-finding principle as app/job_health.py: a
missing or stale result file must surface as a problem, not look clean."""

from __future__ import annotations

import dataclasses
import datetime
import json
from pathlib import Path

STALE_AFTER = datetime.timedelta(days=2)


@dataclasses.dataclass
class TimerAuditResult:
    checked_at: datetime.datetime | None
    expected_not_installed: list[str]
    orphans: list[str]
    not_enabled_or_failing: list[str]
    stale: bool
    missing: bool

    @property
    def clean(self) -> bool:
        return (
            not self.missing
            and not self.stale
            and not self.expected_not_installed
            and not self.orphans
            and not self.not_enabled_or_failing
        )


def read_timer_audit(data_dir: Path, now: datetime.datetime | None = None) -> TimerAuditResult:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    result_path = data_dir / "timer_audit.json"
    if not result_path.exists():
        return TimerAuditResult(
            checked_at=None, expected_not_installed=[], orphans=[],
            not_enabled_or_failing=[], stale=False, missing=True,
        )
    data = json.loads(result_path.read_text())
    checked_at = datetime.datetime.fromisoformat(data["checked_at"])
    stale = (now - checked_at) > STALE_AFTER
    return TimerAuditResult(
        checked_at=checked_at,
        expected_not_installed=data.get("expected_not_installed", []),
        orphans=data.get("orphans", []),
        not_enabled_or_failing=data.get("not_enabled_or_failing", []),
        stale=stale,
        missing=False,
    )
