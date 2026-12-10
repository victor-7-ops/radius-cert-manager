"""Entry point for a systemd timer: a daily fleet-status summary
(handoff task O2's "also worth adding" list). fleet_watch is edge-
triggered on purpose -- correct for noise, but it means a site broken
Monday goes silent by Tuesday. This always fires, once a day.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db
from app.main import create_app


def main() -> int:
    app = create_app()
    session = app.state.get_db_session()
    try:
        app.state.send_daily_digest()
    except Exception:
        db.record_job_run(session, "daily_digest", success=False)
        raise
    db.record_job_run(session, "daily_digest", success=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
