"""Round 12 Z1: CLI so a plain-shell job (backup_push.sh) or a script
that opens a different DB than the live one (restore_check.py) can
still leave a ScheduledJobRun trace, the same telemetry Round 11's
Python-based cron jobs get via app.state.get_db_session() + db.record_job_run().

Call from BOTH the success and failure paths of the calling script --
a job that records nothing and a job that explicitly records failure
must not look the same to app/job_health.py's overdue check.

This must never be able to make an otherwise-successful backup look
failed just because the recorder itself couldn't write (DB locked,
absent, whatever). Any exception here is logged loudly to stderr and
still exits 0 -- the caller's own exit code is what actually reflects
whether the real job succeeded.

Usage:
    python -m scripts.record_job_run <name> --success
    python -m scripts.record_job_run <name> --failure
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[2] not in ("--success", "--failure"):
        print(__doc__, file=sys.stderr)
        return 1

    name = sys.argv[1]
    success = sys.argv[2] == "--success"

    try:
        from app import config, db

        settings = config.load_settings()
        engine = db.make_engine(str(settings.db_path))
        session = db.make_session_factory(engine)()
        try:
            db.record_job_run(session, name, success=success)
        finally:
            session.close()
    except Exception as exc:
        print(f"record_job_run: FAILED to record {name!r} (success={success}): {exc!r}", file=sys.stderr)
        print("record_job_run: this does NOT reflect on whether the actual job succeeded -- only that this telemetry write failed.", file=sys.stderr)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
