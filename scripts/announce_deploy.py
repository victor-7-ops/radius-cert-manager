"""Manual deploy-summary announcement to Slack (deploy/SLACK-INTEGRATION-DESIGN.md
Part 1). Run by hand right after a hub deploy or an fr1/fr2 release_deploy
-- deliberately NOT git-hook-triggered. A hook firing on every commit, not
just ones that reach a live box, would be noise, and this repo's Round 15
decision was no CI-triggered deploys; this keeps that same "a human decided
this is done" gate for the announcement too.

Usage:
    python -m scripts.announce_deploy --tag v2026.12.18 --summary "Fixed duplicate fleet alerts and false agent_behind flags"
    python -m scripts.announce_deploy --tag v2026.12.18 --summary "..." --target fr1 fr2
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import create_app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="release tag just deployed, e.g. v2026.12.18")
    parser.add_argument("--summary", required=True, help="one-line human summary of what shipped")
    parser.add_argument(
        "--target", nargs="*", default=["hub"],
        help="where this was deployed (e.g. hub, fr1, fr2); defaults to hub",
    )
    args = parser.parse_args()

    app = create_app()
    targets = ", ".join(args.target)
    message = f"Deployed {args.tag} to {targets}: {args.summary}"
    app.state.alert(message, level=logging.INFO)  # a routine deploy isn't an error
    print(message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
