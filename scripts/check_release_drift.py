"""W2 drift detection (Round 15 B3) -- the part that matters most: compare
what's installed against what the last deploy said should be there, per
file, by hash. This is what would have caught the drifted backup script
on day one instead of day four.

Reads release_info.json (written by scripts/release_deploy.py) for the
manifest to check against -- not a fresh git read, so drift is always
relative to what was actually last deployed, not whatever the repo's
tip currently looks like.

Forwarded to the hub via site_agent's checkin, same bridge pattern as
restore_check_result.json (Round 12 Z1) and timer_audit.json.
"""

from __future__ import annotations

import datetime
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.release_manifest import FILE_MAP, compare

RELEASE_INFO_PATH = Path("/var/lib/certmanager-agent/release_info.json")
DRIFT_RESULT_PATH = Path(os.environ.get(
    "RELEASE_DRIFT_RESULT_PATH", "/var/lib/certmanager-agent/release_drift_result.json"
))


def check_drift(release_info: dict) -> dict:
    manifest = release_info.get("manifest", {})
    drifted = compare(manifest, FILE_MAP) if manifest else [f.repo_path for f in FILE_MAP]
    return {
        "clean": not drifted,
        "drifted_files": drifted,
        "release_tag": release_info.get("tag"),
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def main() -> int:
    if not RELEASE_INFO_PATH.exists():
        result = {
            "clean": False,
            "drifted_files": [f.repo_path for f in FILE_MAP],
            "release_tag": None,
            "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "error": "no release has ever been deployed on this host",
        }
    else:
        release_info = json.loads(RELEASE_INFO_PATH.read_text())
        result = check_drift(release_info)

    DRIFT_RESULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    DRIFT_RESULT_PATH.write_text(json.dumps(result))

    if result["clean"]:
        print(f"Release drift check OK: {result['release_tag']} matches what's installed.")
        return 0
    print(f"RELEASE DRIFT DETECTED: {', '.join(result['drifted_files'])}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
