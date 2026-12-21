"""Entry point for a systemd timer: post the daily fleet status to Slack
(deploy/SLACK-INTEGRATION-DESIGN.md Part 2). Reuses app/slack_commands.py's
cmd_status so the digest and /certmanager status always say the same thing.
"""

import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db, slack_commands
from app.main import create_app


def main() -> int:
    app = create_app()
    session = app.state.get_db_session()
    try:
        message = slack_commands.cmd_status(session)
        app.state.alert(f"Daily digest -- {message}", level=logging.INFO)
    except Exception:
        db.record_job_run(session, "daily_digest", success=False)
        raise
    db.record_job_run(session, "daily_digest", success=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
