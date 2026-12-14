"""Round 14 G: compares the *.timer units this repo ships (deploy/*.timer)
against what's actually installed and enabled on the host's systemd. Runs
ON THE HOST directly (not via `docker exec` like the other scheduled jobs)
-- the container has no access to the host's systemd or git checkout.
Writes its result to the HOST path that's bind-mounted into the container
at /data (docker-compose.yml: /srv/data/certmanager:/data) -- this script
itself runs outside the container, so it must use the host-side path, not
the container's /data.

Nothing compared repo to host before this: that's exactly how 5 of 11
timers went uninstalled and 2 orphans existed unnoticed until a backup had
already been silently failing for four days (Round 12 Z3 handoff).
"""
from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_DEPLOY_DIR = Path(__file__).resolve().parent.parent / "deploy"
DATA_DIR = Path(os.environ.get("CERTMANAGER_HOST_DATA_DIR", "/srv/data/certmanager"))
RESULT_PATH = DATA_DIR / "timer_audit.json"

# Timers this app owns -- used to decide what counts as an "orphan" rather
# than flagging every unrelated timer already on the host (logrotate,
# apt-daily, etc). A unit matches if its name starts with one of these.
OWNED_PREFIXES = ("certmanager-", "backup-restore-check", "fleet_watch", "retention")


def list_expected_timers(deploy_dir: Path) -> set[str]:
    return {p.stem for p in deploy_dir.glob("*.timer")}


def parse_installed_timers(list_unit_files_output: str) -> set[str]:
    """Parses `systemctl list-unit-files --type=timer --no-legend` lines:
    'name.timer         enabled         enabled'"""
    names = set()
    for line in list_unit_files_output.splitlines():
        line = line.strip()
        if not line:
            continue
        unit = line.split()[0]
        if unit.endswith(".timer"):
            names.add(unit[: -len(".timer")])
    return names


def is_owned(name: str) -> bool:
    return any(name.startswith(prefix) for prefix in OWNED_PREFIXES)


def categorize(
    expected: set[str],
    installed: set[str],
    enabled: dict[str, str],
    failed: dict[str, bool],
) -> dict[str, list[str]]:
    expected_not_installed = sorted(expected - installed)
    orphans = sorted(name for name in (installed - expected) if is_owned(name))
    not_enabled_or_failing = sorted(
        name
        for name in (expected & installed)
        if enabled.get(name) != "enabled" or failed.get(name)
    )
    return {
        "expected_not_installed": expected_not_installed,
        "orphans": orphans,
        "not_enabled_or_failing": not_enabled_or_failing,
    }


def _run(cmd: list[str]) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout


def main() -> int:
    expected = list_expected_timers(REPO_DEPLOY_DIR)
    installed = parse_installed_timers(_run(["systemctl", "list-unit-files", "--type=timer", "--no-legend"]))

    enabled: dict[str, str] = {}
    failed: dict[str, bool] = {}
    for name in expected | installed:
        enabled[name] = _run(["systemctl", "is-enabled", f"{name}.timer"]).strip()
        # is-failed checks the oneshot .service's last run, not the timer
        # itself -- a timer can be enabled and firing while its last run
        # still failed (exactly the certmanager-backup incident).
        failed[name] = _run(["systemctl", "is-failed", f"{name}.service"]).strip() == "failed"

    categories = categorize(expected, installed, enabled, failed)
    result = {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        **categories,
    }
    RESULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULT_PATH.write_text(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
