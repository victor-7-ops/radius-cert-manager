"""Entry point for a systemd timer: alert on NEW /health page warnings
(deploy/SLACK-INTEGRATION-DESIGN.md Part 1). Same edge-triggered shape as
scripts/fleet_watch.py -- a standing warning must not repost every run,
but a warning nobody noticed because nobody opened /health is exactly the
gap this closes.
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
        app.state.check_health_findings()
    except Exception:
        db.record_job_run(session, "health_findings_check", success=False)
        raise
    db.record_job_run(session, "health_findings_check", success=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
